//! Shared rustls helpers for the QUIC connections.
//!
//! Two modes: rooms with a shared secret use [`room_cert`] + [`RoomVerifier`]
//! (mutual TLS pinned to a deterministic room identity); rooms without one
//! fall back to [`NoVerifier`] for interop with legacy peers.

use anyhow::Context;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, SignatureScheme};

/// Accept any certificate (legacy mode: rooms without a shared secret).
///
/// Kept only for interop with peers that predate room authentication. With a
/// room secret configured, both ends use [`RoomVerifier`] instead.
#[derive(Debug)]
pub struct NoVerifier;

impl ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

/// Derive the room's deterministic Ed25519 identity from the room secret.
///
/// Every member computes the identical key pair and certificate DER (rcgen's
/// defaults are fixed: constant validity window and CN, serial number =
/// SHA-256 of the public key), so pinning the DER is equivalent to knowing the
/// room secret — the handshake signature must verify under this exact key.
pub fn room_cert(
    secret: &[u8],
) -> anyhow::Result<(CertificateDer<'static>, PrivateKeyDer<'static>)> {
    let seed = crate::auth::room_key(secret, b"quic-cert-ed25519");
    // Ed25519 PKCS#8 v1 DER: fixed algorithm header + the 32-byte seed.
    let mut pkcs8 = [0u8; 48];
    pkcs8[..16].copy_from_slice(&[
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
        0x04, 0x20,
    ]);
    pkcs8[16..].copy_from_slice(&seed);
    let key = PrivateKeyDer::Pkcs8(pkcs8.to_vec().into());
    let kp = rcgen::KeyPair::try_from(&key).context("parse room-derived Ed25519 key")?;
    let params = rcgen::CertificateParams::new(vec!["peer".to_string()])
        .context("room certificate params")?;
    let cert = params.self_signed(&kp).context("self-sign room certificate")?;
    Ok((cert.der().clone(), key))
}

/// Mutual-TLS verifier pinning the peer to the room identity certificate.
///
/// DER equality alone would accept a replayed certificate, so handshake
/// signatures are still verified under the pinned public key: only a holder
/// of the room secret (the matching private key) can complete a handshake.
pub struct RoomVerifier {
    expected: CertificateDer<'static>,
    algs: WebPkiSupportedAlgorithms,
}

impl std::fmt::Debug for RoomVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RoomVerifier")
    }
}

impl RoomVerifier {
    pub fn new(expected: CertificateDer<'static>, algs: WebPkiSupportedAlgorithms) -> Self {
        Self { expected, algs }
    }

    fn check_pin(&self, cert: &CertificateDer<'_>) -> Result<(), rustls::Error> {
        if cert.as_ref() == self.expected.as_ref() {
            Ok(())
        } else {
            Err(rustls::Error::General(
                "certificate does not match the room identity".into(),
            ))
        }
    }
}

impl ServerCertVerifier for RoomVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.check_pin(end_entity)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

impl ClientCertVerifier for RoomVerifier {
    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.check_pin(end_entity)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }

    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }
}

/// Server-certificate verifier pinning a SHA-256 fingerprint.
///
/// Self-signed signaling deployments have no CA chain to validate; the
/// certificate is instead pinned by the SHA-256 of its DER, printed by the
/// server at startup. Handshake signatures are still verified under the
/// presented certificate, so a replayed certificate alone cannot complete a
/// handshake without the matching private key.
#[derive(Debug)]
pub struct PinnedFingerprintVerifier {
    digest: [u8; 32],
    algs: WebPkiSupportedAlgorithms,
}

impl PinnedFingerprintVerifier {
    /// Parse a 64-character hex SHA-256 fingerprint (colons/spaces tolerated).
    pub fn from_hex(value: &str) -> anyhow::Result<Self> {
        let cleaned: String = value.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        if cleaned.len() != 64 {
            anyhow::bail!("certificate pin must be 64 hex characters (SHA-256)");
        }
        let mut digest = [0u8; 32];
        for (i, chunk) in cleaned.as_bytes().chunks(2).enumerate() {
            let hi = (chunk[0] as char).to_digit(16).expect("hex digit") as u8;
            let lo = (chunk[1] as char).to_digit(16).expect("hex digit") as u8;
            digest[i] = (hi << 4) | lo;
        }
        Ok(Self {
            digest,
            algs: rustls::crypto::ring::default_provider().signature_verification_algorithms,
        })
    }
}

impl ServerCertVerifier for PinnedFingerprintVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        use sha2::{Digest, Sha256};
        let got = Sha256::digest(end_entity.as_ref());
        if got.as_slice() == self.digest {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "server certificate does not match the configured SHA-256 pin".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn room_cert_is_deterministic_and_secret_bound() {
        let (a, ka) = room_cert(b"room-secret").unwrap();
        let (b, kb) = room_cert(b"room-secret").unwrap();
        assert_eq!(a.as_ref(), b.as_ref(), "same secret must yield identical DER");
        assert_eq!(ka.secret_der(), kb.secret_der());
        let (c, _) = room_cert(b"other-room").unwrap();
        assert_ne!(a.as_ref(), c.as_ref(), "different secret must yield a different cert");
    }

    #[test]
    fn room_verifier_pins_exact_der() {
        let (cert, _) = room_cert(b"room-secret").unwrap();
        let algs = rustls::crypto::ring::default_provider().signature_verification_algorithms;
        let v = RoomVerifier::new(cert.clone(), algs);
        let now = UnixTime::now();
        assert!(v
            .verify_server_cert(&cert, &[], &ServerName::try_from("peer").unwrap(), &[], now)
            .is_ok());
        assert!(v.verify_client_cert(&cert, &[], now).is_ok());
        let (other, _) = room_cert(b"other-room").unwrap();
        assert!(v
            .verify_server_cert(&other, &[], &ServerName::try_from("peer").unwrap(), &[], now)
            .is_err());
        assert!(v.verify_client_cert(&other, &[], now).is_err());
    }
}
