//! Measures what a punch footprint costs THIS machine's router.
//!
//! Temporary diagnostic, not part of the product. Replays the per-round send
//! pattern of the old engine (`66 sockets × 512 ports`, paced 8 ports / 12 ms)
//! and of the new one (`32 ports from socket 0`, plus a 66-socket hold every
//! 2 s), while a SEPARATE socket measures STUN round-trips once a second —
//! i.e. what any other app on the LAN would feel.
//!
//! Burst targets are TEST-NET-3 (RFC 5737): never routed, so the packets die
//! upstream instead of at a peer. The local cost under test — new NAT sessions
//! through our own router — is identical either way.
//!
//!   cargo run -p p2p-tunnel-core --release --example footprint -- <idle|old|new> [secs]

use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// RFC 5737 TEST-NET-3: guaranteed never to be a real host.
const BURST_IP: &str = "203.0.113.7";
const SOCKETS: usize = 66; // 2 primary + 64 fan-out, as the pool allocates

fn health(sock: &UdpSocket, server: SocketAddr) -> Option<Duration> {
    let req = p2p_tunnel_core::probe::stun::build_probe_packet();
    let t0 = Instant::now();
    sock.send_to(&req, server).ok()?;
    let mut buf = [0u8; 1024];
    while t0.elapsed() < Duration::from_millis(900) {
        let Ok((n, _)) = sock.recv_from(&mut buf) else { return None };
        if p2p_tunnel_core::probe::stun::is_binding_response(&buf[..n]) {
            return Some(t0.elapsed());
        }
    }
    None
}

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_else(|| "idle".into());
    let secs: u64 = std::env::args()
        .nth(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(20);
    let server = "stun.hitv.com:3478"
        .to_socket_addrs()
        .expect("resolve stun")
        .find(|a| a.is_ipv4())
        .expect("ipv4 stun");

    let probe = UdpSocket::bind("0.0.0.0:0").expect("bind probe");
    probe
        .set_read_timeout(Some(Duration::from_millis(900)))
        .expect("timeout");

    let stop = Arc::new(AtomicBool::new(false));
    let sent = Arc::new(AtomicU64::new(0));
    let rounds = Arc::new(AtomicU64::new(0));
    let worker = {
        let (stop, sent, rounds, mode) = (stop.clone(), sent.clone(), rounds.clone(), mode.clone());
        std::thread::spawn(move || {
            let socks: Vec<UdpSocket> = (0..SOCKETS)
                .map(|_| UdpSocket::bind("0.0.0.0:0").expect("bind burst"))
                .collect();
            let ip: std::net::Ipv4Addr = BURST_IP.parse().expect("test-net ip");
            let pkt = [0u8; 42]; // a Probe frame's size on the wire
            let mut round: u32 = 0;
            let dst = |n: u32| SocketAddr::new(ip.into(), 10_000 + (n % 50_000) as u16);
            while !stop.load(Ordering::Relaxed) {
                match mode.as_str() {
                    // Old engine: every candidate port from every socket.
                    "old" => {
                        for i in 0..512u32 {
                            let d = dst(round * 512 + i);
                            for s in &socks {
                                let _ = s.send_to(&pkt, d);
                            }
                            sent.fetch_add(SOCKETS as u64, Ordering::Relaxed);
                            if i % 8 == 7 {
                                std::thread::sleep(Duration::from_millis(12));
                            }
                        }
                    }
                    // New engine: seek from socket 0 only, hold every 2 s.
                    // SEEK_PER_ROUND ports every ROUND_GAP, paced by the bucket.
                    "new" => {
                        let per_round: u32 = std::env::args()
                            .nth(3)
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(96);
                        for i in 0..per_round {
                            let _ = socks[0].send_to(&pkt, dst(round * per_round + i));
                            sent.fetch_add(1, Ordering::Relaxed);
                            if i % 8 == 7 {
                                std::thread::sleep(Duration::from_millis(27));
                            }
                        }
                        if round.is_multiple_of(4) {
                            let d = SocketAddr::new(ip.into(), 9_999);
                            for s in &socks {
                                let _ = s.send_to(&pkt, d);
                            }
                            sent.fetch_add(SOCKETS as u64, Ordering::Relaxed);
                        }
                        // The pacing above already fills most of ROUND_GAP.
                        std::thread::sleep(Duration::from_millis(150));
                    }
                    _ => std::thread::sleep(Duration::from_millis(200)),
                }
                round += 1;
                rounds.store(round as u64, Ordering::Relaxed);
            }
        })
    };

    let base: Vec<String> = (0..3)
        .map(|_| match health(&probe, server) {
            Some(d) => format!("{}ms", d.as_millis()),
            None => "LOST".into(),
        })
        .collect();
    println!("mode={mode} secs={secs}  baseline: {}", base.join(" "));

    let t0 = Instant::now();
    let mut samples: Vec<String> = Vec::new();
    while t0.elapsed() < Duration::from_secs(secs) {
        samples.push(match health(&probe, server) {
            Some(d) => format!("{}ms", d.as_millis()),
            None => "LOST".into(),
        });
        std::thread::sleep(Duration::from_millis(1000));
    }
    stop.store(true, Ordering::Relaxed);
    let _ = worker.join();

    let lost = samples.iter().filter(|s| *s == "LOST").count();
    let n = sent.load(Ordering::Relaxed);
    let r = rounds.load(Ordering::Relaxed).max(1);
    println!("  samples: {}", samples.join(" "));
    println!(
        "  LOST {lost}/{}   sent {n} pkts in {r} rounds ({} pkts/round, {} pps avg, {:.1} Mbps)",
        samples.len(),
        n / r,
        n / secs.max(1),
        (n as f64 * 62.0 * 8.0) / (secs as f64 * 1_000_000.0)
    );
}
