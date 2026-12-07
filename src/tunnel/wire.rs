//! Bytes on the wire: flushing a payload, TLS/transport configuration and the
//! optional zstd envelope.

use super::*;

/// 使用独立高优先级流发送，避免退出通知排在普通应用消息队列后面。
pub(super) async fn write_payload_flushed(conn: &quinn::Connection, payload: Bytes) -> Result<()> {
    let send = conn.open_uni().await.context("open exit stream")?;
    send.set_priority(10).context("prioritize exit stream")?;
    let mut framed = FramedWrite::new(send, codec());
    framed.send(payload).await.context("write exit frame")?;
    let mut send = framed.into_inner();
    send.finish().context("finish exit stream")?;
    match send.stopped().await.context("wait for exit frame delivery")? {
        None => Ok(()),
        Some(code) => anyhow::bail!("peer stopped exit stream: {code}"),
    }
}

/// TLS configs for the P2P mesh.
///
/// With a room secret: both ends present the deterministic room certificate
/// and pin the peer's to it (mutual TLS) — only a room member can complete a
/// handshake, in either direction. Without one: legacy random self-signed
/// cert + accept-any verifier, for interop with unauthenticated peers.
pub(super) fn tls_configs(opts: &TunnelOptions) -> Result<(ServerConfig, ClientConfig, ClientConfig)> {
    let provider = cipher_provider(opts.cipher_pref);
    let room_mode = !opts.room_secret.is_empty();
    let (cert, key) = if room_mode {
        crate::tls::room_cert(&opts.room_secret).context("derive room certificate")?
    } else {
        let ck =
            generate_simple_self_signed(vec!["peer".to_string(), "localhost".to_string()])
                .context("generate self-signed cert")?;
        let cert = CertificateDer::from(ck.cert.der().to_vec());
        let key = PrivateKeyDer::try_from(ck.signing_key.serialize_der())
            .map_err(|e| anyhow::anyhow!("convert private key: {}", e))?;
        (cert, key)
    };
    // PrivateKeyDer is not Clone; both configs need it, so reload from DER.
    let key_der = key.secret_der().to_vec();
    let load_key = || PrivateKeyDer::Pkcs8(key_der.clone().into());

    let server_builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("server tls versions")?;
    let server_crypto = if room_mode {
        server_builder
            .with_client_cert_verifier(Arc::new(RoomVerifier::new(
                cert.clone(),
                provider.signature_verification_algorithms,
            )))
            .with_single_cert(vec![cert.clone()], load_key())
            .context("server tls config")?
    } else {
        server_builder
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], load_key())
            .context("server tls config")?
    };
    let mut server_config = ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(server_crypto).context("quic server crypto")?,
    ));
    server_config.transport_config(transport_config(matches!(opts.weak_mode, WeakMode::On)));

    let client_builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("client tls versions")?
        .dangerous();
    let client_crypto = if room_mode {
        client_builder
            .with_custom_certificate_verifier(Arc::new(RoomVerifier::new(
                cert.clone(),
                provider.signature_verification_algorithms,
            )))
            .with_client_auth_cert(vec![cert], load_key())
            .context("client tls config")?
    } else {
        client_builder
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth()
    };
    let crypto = Arc::new(QuicClientConfig::try_from(client_crypto).context("quic client crypto")?);
    let mut client_config = ClientConfig::new(crypto.clone());
    client_config.transport_config(transport_config(matches!(opts.weak_mode, WeakMode::On)));
    // Same TLS, different transport parameters: chosen per peer in auto mode.
    let mut client_weak = ClientConfig::new(crypto);
    client_weak.transport_config(transport_config(true));

    Ok((server_config, client_config, client_weak))
}

/// Ring-backed crypto provider with the TLS 1.3 suite order adjusted to the
/// user's preference. Every suite stays in the list — this is a preference,
/// not a filter, so an AES-preferring and a ChaCha20-preferring peer still
/// negotiate the intersection instead of failing the handshake.
pub(super) fn cipher_provider(pref: CipherPref) -> Arc<rustls::crypto::CryptoProvider> {
    use rustls::crypto::ring::cipher_suite;
    let mut p = rustls::crypto::ring::default_provider();
    let aes256 = cipher_suite::TLS13_AES_256_GCM_SHA384;
    let aes128 = cipher_suite::TLS13_AES_128_GCM_SHA256;
    let chacha = cipher_suite::TLS13_CHACHA20_POLY1305_SHA256;
    p.cipher_suites = match pref {
        // Ring's stock order already prefers AES-GCM.
        CipherPref::Auto | CipherPref::AesGcm => vec![aes256, aes128, chacha],
        CipherPref::ChaCha20 => vec![chacha, aes256, aes128],
    };
    Arc::new(p)
}

pub(super) fn transport_config(weak: bool) -> Arc<TransportConfig> {
    let mut t = TransportConfig::default();
    // BBR: better throughput/latency behavior than CUBIC on lossy P2P paths.
    t.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    if weak {
        // Weak-network profile (dialed in whenever the KCP switch is on):
        // NAT mappings on
        // the CGNAT/QoS paths this targets lapse quickly, so keep every
        // binding warm at 500 ms; a short idle timeout surfaces dead links
        // fast (the punch loop then re-homes the peer); halved windows keep
        // in-flight bytes low so a loss burst can't wreck a large stream.
        t.keep_alive_interval(Some(Duration::from_millis(500)));
        t.max_idle_timeout(Some(Duration::from_secs(10).try_into().unwrap()));
        t.stream_receive_window(VarInt::from_u32(1024 * 1024));
        t.receive_window(VarInt::from_u32(4 * 1024 * 1024));
        t.send_window(4 * 1024 * 1024);
    } else {
        t.keep_alive_interval(Some(Duration::from_secs(1)));
        t.max_idle_timeout(Some(Duration::from_secs(30).try_into().unwrap()));
        // Flow-control windows: big enough that a low-RTT direct link isn't
        // window-stalled (a couple MiB already covers hundreds of MB/s at LAN RTT),
        // but deliberately NOT huge. quinn aborts the *entire connection* once one
        // stream's receive buffer holds >1024 discontiguous chunks
        // ("too many gaps in stream buffer"), and the ceiling on simultaneous gaps
        // is the per-stream window divided by the MTU. A 16 MiB window would allow
        // ~14k packets in flight, so any loss burst trips the cliff and kills every
        // transfer; 2 MiB keeps the worst case far below it. Throughput is bounded
        // by the congestion controller and the UDP buffers, not by these.
        t.stream_receive_window(VarInt::from_u32(2 * 1024 * 1024));
        t.receive_window(VarInt::from_u32(8 * 1024 * 1024));
        t.send_window(8 * 1024 * 1024);
    }
    // The abstract socket can't sense the real path MTU, so fix the MTU at the
    // QUIC minimum and disable discovery. Streams segment
    // automatically, so large payloads are split across QUIC frames.
    t.initial_mtu(1200);
    t.mtu_discovery_config(None);
    // Screen video rides unreliable QUIC DATAGRAM frames. quinn 0.11 has no
    // Blocked error: the send queue drops under pressure, which is the
    // semantics video wants. The receive side needs room for several frames
    // in flight while the reassembler drains them.
    t.datagram_send_buffer_size(256 * 1024);
    t.datagram_receive_buffer_size(Some(256 * 1024));
    Arc::new(t)
}

/// Outbound framing: zstd-compress `payload` into a tagged frame when that
/// meaningfully shrinks it; otherwise hand back the plain payload (exactly
/// the pre-options wire format). Only the sender opts in — decoders always
/// accept both forms.
pub(super) fn encode_outbound(payload: &[u8], compression: bool) -> Bytes {
    if !compression || payload.len() < COMPRESS_MIN || payload.len() > u16::MAX as usize {
        return Bytes::copy_from_slice(payload);
    }
    if let Ok(c) = zstd::bulk::compress(payload, 1) {
        // tag(1) + orig-len(2) overhead must still leave a ~10% win: a
        // 1-byte saving is not worth the decompression CPU on the far side.
        if c.len() + 3 < payload.len() * 9 / 10 {
            let mut out = BytesMut::with_capacity(3 + c.len());
            out.put_u8(TAG_ZSTD);
            out.put_u16(payload.len() as u16);
            out.put_slice(&c);
            return out.freeze();
        }
    }
    Bytes::copy_from_slice(payload)
}

/// Inbound framing: unwrap the optional compressed tag; untagged payloads
/// (compression-off senders, older peers, plain IP packets) pass through
/// verbatim. `None` marks a corrupt compressed frame, which the caller drops.
pub(super) fn decode_inbound(pkt: Bytes) -> Option<Bytes> {
    if pkt.first() != Some(&TAG_ZSTD) {
        return Some(pkt);
    }
    if pkt.len() < 3 {
        return None;
    }
    let orig = u16::from_be_bytes([pkt[1], pkt[2]]) as usize;
    match zstd::bulk::decompress(&pkt[3..], orig) {
        Ok(v) if v.len() == orig => Some(Bytes::from(v)),
        _ => None,
    }
}


