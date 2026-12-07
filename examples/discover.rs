//! Minimal STUN discovery: open a data plane, classify the NAT, print the
//! profile. No signaling server or peer needed — this is the first call any
//! application makes before it can punch.
//!
//!   cargo run --example discover

use std::time::Duration;

use p2p_tunnel_core::transport::Dataplane;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Two primary v4 sockets, ephemeral port. Fan-out sockets are opened on
    // demand by the punch engine.
    let plane = Dataplane::new(2, 0)?;

    let servers = vec![
        "stun.cloudflare.com:3478".to_string(),
        "stun.l.google.com:19302".to_string(),
    ];

    // `lan_exclude` keeps caller-declared subnets out of the advertised LAN
    // endpoints. Empty here: this example has no virtual interface of its own.
    let profile = p2p_tunnel_core::profile::discover(
        servers,
        &plane.pool,
        /* enable_ipv6 */ true,
        &[],
    )
    .await;

    println!("NAT kind: {:?}", profile.kind);
    println!("public endpoints: {:?}", profile.public_endpoints());
    println!("LAN endpoints:    {:?}", profile.lan_endpoints());
    println!("IPv6 endpoint:    {:?}", profile.ipv6_endpoint());

    // The wire form peers exchange through any signaling channel.
    let wire = p2p_tunnel_core::profile::nat_to_proto(&profile);
    println!("wire profile: {wire:?}");

    // Keep the tasks alive briefly so any pending probe replies drain before
    // the runtime shuts down.
    tokio::time::sleep(Duration::from_millis(200)).await;
    Ok(())
}
