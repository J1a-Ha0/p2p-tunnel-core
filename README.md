# p2p-tunnel-core

[![crates.io](https://img.shields.io/crates/v/p2p-tunnel-core.svg)](https://crates.io/crates/p2p-tunnel-core)
[![docs.rs](https://img.shields.io/docsrs/p2p-tunnel-core)](https://docs.rs/p2p-tunnel-core)
[![license](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE-APACHE)

NAT traversal and UDP hole-punching engine, with QUIC/KCP transport on top.

**English** | [中文](#p2p-tunnel-core-中文说明)

---

## What it is

`p2p-tunnel-core` answers two questions for peer-to-peer applications:

1. **How do two machines behind NAT reach each other?** — STUN discovery, NAT
   classification, predictive hole punching, confirmed direct paths.
2. **Once the path is open, how do bytes flow?** — a compact 20-byte datagram
   frame (with optional HMAC authentication) and QUIC / KCP tunnels carried
   over the punched path.

It is deliberately **signaling-free**. The library never "finds" peers and
never talks to a server. You hand it the peer's endpoint list — through your
own server, MQTT, an invitation code, anything — and it does the punching.

## Architecture

```text
┌──────────────────────────────────────────────────────────────┐
│ Session layer   QuicTunnel / KcpTunnel                       │  streams, datagrams,
│                                                              │  encryption, congestion control
├──────────────────────────────────────────────────────────────┤
│ Framing layer   Frame (20 B, CRC-32) + auth                  │  addressing, kind dispatch,
│                                                              │  probe/ack + data HMAC
├──────────────────────────────────────────────────────────────┤
│ Path layer      probe → punch → RouteTable                   │  STUN discovery, predictive
│                                                              │  punching, direct paths
└──────────────────────────────────────────────────────────────┘
                              ▼
                    UdpPool (multi-socket data plane)
```

## Features

### Discovery — `probe`, `nat`, `profile`, `net_profile`

- STUN binding requests/responses (RFC 5389 subset) with transaction-id
  validation.
- NAT classification (`cone` / `symmetric` / `unknown`) by comparing mapped
  endpoints across multiple STUN servers.
- Public-port discovery **on the actual data socket** (the port peers target
  must come from the socket the data will flow through).
- Host address discovery: global IPv6 (egress probe + interface enumeration),
  physical LAN IPv4 (virtual adapters and caller-declared subnets excluded).
- `NatProfile { public[], lan[], ipv6 }` — the peer network profile, exchanged
  as a hand-written prost `PeerNet` message (no `protoc` required).

### Punching — `punch`

- Layered send strategy: IPv6 direct probe → LAN direct probe → exact public
  endpoints → predicted-port search on symmetric NATs.
- Hold/seek dual role: held sockets keep the NAT mapping alive while the main
  socket searches candidate ports.
- Per-peer learned models (observed ports, prediction, history seeds) and a
  stall-mint mechanism that binds fresh mappings when a campaign stalls.
- A global token-bucket pacer shared across peers, so many peers cannot
  multiply the packet budget.
- `RouteTable` with candidate vs confirmed paths, per-peer caps, and separate
  liveness (`last_active`) / validation (`last_validated`) timestamps — a
  forged packet can refresh liveness but never resurrect a path.

### Data plane — `transport`

- `bind_udp`: non-blocking sockets, IPv6 v6-only, 8 MiB send/receive buffers,
  Windows ICMP-port-unreachable reset suppression.
- `UdpPool`: primary IPv4/IPv6 sockets plus on-demand fan-out sockets; every
  inbound packet carries a `SendPath` (which local socket, which remote
  address), so replies always leave through the socket that received them.
- `Dataplane` bundles the pool and the punch coordinator.

### Framing & authentication — `frame`, `auth`

- Fixed 20-byte frame: `magic | version | kind | src | dst | len | flags |
  crc32`, six kinds (`Relay`, `Probe`, `Ack`, `Tunnel`, `App`, `Kcp`).
- HKDF-SHA256 key derivation with domain separation (control key, QUIC
  certificate seed, KCP key never reuse bytes).
- Challenge/response probe authentication: `nonce(8) || truncated
  HMAC-SHA256(header || nonce)` — forged acks cannot hijack a path, replays
  fail against fresh challenges.
- Optional data-frame HMAC for App/Relay payloads on paths without TLS.

### QUIC tunnel — `tunnel`, `tls`

- A virtual `AsyncUdpSocket` that runs `quinn` over the punched path (QUIC
  packets are wrapped as `Frame(Tunnel)` datagrams).
- One connection per peer pair in each direction; a deterministic
  `media_connection` rule picks the connection used for media datagrams.
- Parallel uni streams for payload delivery (round-robin, so one
  flow-control-stalled stream cannot hold up the rest).
- A dedicated ordered input lane (`send_input`) for keyboard/mouse — strict
  FIFO, drops rather than re-routes.
- Unreliable QUIC DATAGRAM for media (256 KiB send/receive buffers, 1280-byte
  MTU, fragmentation is the caller's job).
- Optional zstd compression, weak-network profiles (`Off`/`On`/`Auto`) and
  automatic downgrade on high-RTT / lossy peers.
- TLS identity without a CA: `room_cert` derives an Ed25519 certificate from
  the shared secret, `RoomVerifier` pins both directions.

### KCP channel — `kcp`

- Zero-handshake KCP: conversation id derived symmetrically from the peer-pair
  ids, AEAD key derived from the shared secret — no extra round trip.
- Segments sealed with ChaCha20-Poly1305; capability is proven by traffic
  (encrypted hellos), so unsupported peers never black-hole.
- Aggressive ARQ for lossy / high-jitter links where QUIC's BBR recovers too
  gently.

## Data channels at a glance

| Channel | Carries | Reliability |
| --- | --- | --- |
| QUIC datagram | screen video, audio frames | unreliable, congestion-controlled, lost frames are dropped |
| QUIC uni streams | application messages, inner IP packets, files | reliable, ordered, parallel |
| QUIC input lane | keyboard / mouse | reliable, strictly ordered |
| KCP | inner IP packets on weak links | reliable, aggressive ARQ |
| Raw UDP `Frame(Relay)` | any payload when tunnels are unavailable | best-effort |
| Your signaling relay | last-resort fallback | whatever your relay offers |

## How to use

`p2p-tunnel-core` is a **parts library**: it gives you discovery, punching, path
tracking, framing and tunnels; you orchestrate the punch loop, inbound
dispatch and path health in your application (a few hundred lines — see a
real-world implementation for reference).

```rust,no_run
use p2p_tunnel_core::punch::paths::RouteTable;
use p2p_tunnel_core::punch::{PunchJob, PunchKey};
use p2p_tunnel_core::transport::Dataplane;
use p2p_tunnel_core::auth;

# async fn demo() -> Result<(), Box<dyn std::error::Error>> {
// 1. Data plane: two primary UDP sockets, ephemeral port.
let plane = Dataplane::new(2, 0)?;

// 2. Discover our own profile (STUN + LAN + IPv6).
let my_profile = p2p_tunnel_core::profile::discover(
    vec!["stun.cloudflare.com:3478".into()],
    &plane.pool,
    true,  // enable IPv6 direct paths
    &[],   // subnets to keep out of the advertised LAN endpoints
).await;

// 3. Exchange profiles through YOUR signaling channel.
let wire = p2p_tunnel_core::profile::nat_to_proto(&my_profile); // prost PeerNet
// ... send `wire` to the peer; receive and decode the peer's ...
let peer_profile = p2p_tunnel_core::profile::proto_to_nat(&peer_wire);

// 4. Punch until the path is confirmed. Drive this from a loop until
//    `routes.has_direct_route(&peer_ip)` turns true.
let routes = RouteTable::new();
let probe = auth::plain_probe(my_id, peer_id);
let job = PunchJob::new(peer_profile).with_key(PunchKey::of_id(peer_id));
plane.puncher.punch(probe.buffer(), job.clone()).await?;

// 5. Optional: a QUIC tunnel over the confirmed path.
let (quic, feed) = p2p_tunnel_core::tunnel::QuicTunnel::new(
    plane.pool.clone(),
    routes.clone(),
    my_id,
    tunnel_sink, // your mpsc::Sender<Bytes> for Frame(Tunnel) datagrams
    p2p_tunnel_core::tunnel::TunnelOptions::default(),
)?;
quic.spawn();
quic.connect_now(peer_id);
if quic.send_payload(peer_id, b"hello") {
    // delivered onto a reliable stream
}
# Ok(()) }
```

Inbound loop (sketch):

```rust,no_run
# use p2p_tunnel_core::{Frame, Kind};
# fn demo(mut rx: impl std::future::Future<Output = ()> ) {}
// let mut rx = plane.pool.take_inbound();
// while let Ok((data, path)) = rx.recv().await {
//     let Ok(frame) = Frame::new(data) else { continue };
//     match frame.kind()? {
//         Kind::Probe => { /* answer with auth::plain_ack or ack_frame */ }
//         Kind::Ack => { /* routes.insert_direct(...) */ }
//         Kind::Tunnel => feed.push(data, src),        // feed QUIC
//         Kind::Kcp => kcp_feed.push(data, src),       // feed KCP
//         Kind::App | Kind::Relay => { /* your payload */ }
//         _ => {}
//     }
// }
```

## Examples

- `cargo run --example discover` — STUN discovery, prints your NAT profile.
- `cargo run --release --example footprint` — measures the punch engine's
  router footprint (diagnostic tool).

## Platform support

Windows x64 (MSVC) only. Other platforms are not supported.

## License

Licensed under the Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE)).

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you shall be licensed as above, without any
additional terms or conditions.

---

# p2p-tunnel-core 中文说明

NAT 穿透与 UDP 打洞引擎，上层可选 QUIC / KCP 传输。

## 它是什么

`p2p-tunnel-core` 回答 P2P 应用的两个问题：

1. **位于 NAT 后面的两台机器怎么互相到达？** —— STUN 发现、NAT 类型分类、预测式打洞、确认直连路径。
2. **路径打通之后，字节怎么流动？** —— 20 字节的自研数据帧（可选 HMAC 认证），以及跑在打洞路径上的 QUIC / KCP 隧道。

它刻意**不包含任何信令**：库本身不找对端、也不连服务器。你把对端的端点清单交给它（通过你自己的服务器、MQTT、邀请码，任何方式都行），它负责把洞打穿。

## 架构

```text
┌──────────────────────────────────────────────────────────────┐
│ 会话层   QuicTunnel / KcpTunnel                              │  流、datagram、加密、拥塞控制
├──────────────────────────────────────────────────────────────┤
│ 封装层   Frame（20 字节，CRC-32）+ auth                       │  寻址、帧类型分发、
│                                                              │  Probe/Ack 与数据帧 HMAC
├──────────────────────────────────────────────────────────────┤
│ 路径层   probe → punch → RouteTable                          │  STUN 发现、预测打洞、
│                                                              │  直连路径记录
└──────────────────────────────────────────────────────────────┘
                              ▼
                    UdpPool（多 socket 数据面）
```

## 功能清单

### 环境发现 —— `probe`、`nat`、`profile`、`net_profile`

- STUN Binding 请求/响应（RFC 5389 子集），带事务 ID 校验。
- NAT 类型分类（`cone` / `symmetric` / `unknown`）：对比多个 STUN 服务器观测到的映射端点。
- **在实际数据 socket 上探测公网端口**（对端要打的端口必须来自数据真正流经的那个 socket）。
- 本机地址发现：全局 IPv6（出口探测 + 接口枚举）、物理网卡 LAN IPv4（自动排除虚拟网卡和调用方声明的网段）。
- `NatProfile { public[], lan[], ipv6 }`：对端网络档案，通过手写的 prost `PeerNet` 消息交换（不需要 `protoc`）。

### 打洞引擎 —— `punch`

- 分层发送策略：IPv6 直探 → LAN 直探 → 公网精确端点 → 对称 NAT 下的端口预测搜索。
- hold / seek 双角色：持有的 socket 持续向已知端点发包维持 NAT 映射，主 socket 同时搜索候选端口。
- 每个对端的学习模型（观测端口、预测、历史种子），以及停滞时"铸造新映射"（stall mint）的救援机制。
- 全局令牌桶限速，跨所有对端共享预算，防止多对端叠加把路由器打爆。
- `RouteTable` 区分候选/已确认路径，每个对端有上限，活跃时间（`last_active`）与挑战验证时间（`last_validated`）分离——伪造包只能刷新活跃、无法复活路径。

### 数据面 —— `transport`

- `bind_udp`：非阻塞 socket、IPv6 v6-only、8 MiB 收发缓冲、Windows 下抑制 ICMP 不可达导致的连接重置。
- `UdpPool`：主 IPv4/IPv6 socket + 按需 fan-out socket；每个入站包都携带 `SendPath`（哪个本地 socket 收的、来自哪个远端地址），回包永远走收包的那个 socket。
- `Dataplane`：把 socket 池和打洞协调器打包成一个入口。

### 封装与认证 —— `frame`、`auth`

- 固定 20 字节帧：`magic | version | kind | src | dst | len | flags | crc32`，六种类型（`Relay`、`Probe`、`Ack`、`Tunnel`、`App`、`Kcp`）。
- HKDF-SHA256 域分离派生（控制帧密钥、QUIC 证书种子、KCP 密钥互不复用）。
- Probe/Ack 挑战应答认证：`nonce(8) || 截断 HMAC-SHA256(帧头 || nonce)` —— 伪造的 Ack 无法劫持路径，重放对不上新挑战。
- 可选的数据帧 HMAC：没有 TLS 的路径上保护 App/Relay 载荷。

### QUIC 隧道 —— `tunnel`、`tls`

- 虚拟 `AsyncUdpSocket`：把 `quinn` 跑在打洞路径上（QUIC 包封装成 `Frame(Tunnel)`）。
- 每对 peer 双向各一条连接；确定性的 `media_connection` 规则选定媒体 datagram 使用的连接。
- 并行 uni 流分发载荷（轮询，单流被流控卡住不影响其它流）。
- 独立的保序 input 通道（`send_input`）：键盘/鼠标严格 FIFO，宁可丢弃也不改路。
- 不可靠 QUIC DATAGRAM 承载媒体（256 KiB 收发缓冲、1280 字节 MTU，分片由调用方负责）。
- 可选 zstd 压缩、弱网模式（`Off`/`On`/`Auto`）、高 RTT/丢包对端自动降级。
- 无 CA 的 TLS 身份：`room_cert` 从共享密钥派生 Ed25519 证书，`RoomVerifier` 双向 pinning。

### KCP 通道 —— `kcp`

- 零握手 KCP：会话号由 peer-pair 对称派生，AEAD 密钥来自共享密钥——不付额外的握手往返。
- 段封装 ChaCha20-Poly1305；能力通过流量自证（加密 hello），不支持的对端自然不会黑洞。
- 激进 ARQ：适合 QUIC 的 BBR 恢复过于保守的高丢包/高抖动链路。

## 数据通道分工

| 通道 | 承载 | 可靠性 |
| --- | --- | --- |
| QUIC datagram | 屏幕视频、音频帧 | 不可靠、受拥塞控制、丢帧直接丢弃 |
| QUIC uni 流 | 应用消息、内层 IP 报文、文件 | 可靠、有序、多条并行 |
| QUIC input 通道 | 键盘 / 鼠标 | 可靠、严格保序 |
| KCP | 弱网链路下的内层 IP 报文 | 可靠、激进 ARQ |
| 裸 UDP `Frame(Relay)` | 隧道不可用时的任意载荷 | 尽力而为 |
| 你的信令中继 | 最后兜底 | 由你的中继实现决定 |

## 使用方式

`p2p-tunnel-core` 是**零件库**：它提供发现、打洞、路径跟踪、帧封装和隧道；打洞循环、入站分发、路径健康管理由你在应用层编排（几百行，参考真实工程实现即可）。

```rust,no_run
use p2p_tunnel_core::punch::paths::RouteTable;
use p2p_tunnel_core::punch::{PunchJob, PunchKey};
use p2p_tunnel_core::transport::Dataplane;
use p2p_tunnel_core::auth;

# async fn demo() -> Result<(), Box<dyn std::error::Error>> {
// 1. 数据面：两个主 UDP socket，系统分配端口。
let plane = Dataplane::new(2, 0)?;

// 2. 发现自己的网络档案（STUN + LAN + IPv6）。
let my_profile = p2p_tunnel_core::profile::discover(
    vec!["stun.cloudflare.com:3478".into()],
    &plane.pool,
    true,  // 启用 IPv6 直连
    &[],   // 需要排除的网段（例如自己的虚拟网卡网段）
).await;

// 3. 通过你自己的信令通道交换档案。
let wire = p2p_tunnel_core::profile::nat_to_proto(&my_profile); // prost PeerNet
// ……把 wire 发给对端；接收并解码对端的档案……
let peer_profile = p2p_tunnel_core::profile::proto_to_nat(&peer_wire);

// 4. 打洞：循环驱动，直到 routes.has_direct_route(&peer_ip) 为真。
let routes = RouteTable::new();
let probe = auth::plain_probe(my_id, peer_id);
let job = PunchJob::new(peer_profile).with_key(PunchKey::of_id(peer_id));
plane.puncher.punch(probe.buffer(), job.clone()).await?;

// 5. 可选：在确认的路径上建 QUIC 隧道。
let (quic, feed) = p2p_tunnel_core::tunnel::QuicTunnel::new(
    plane.pool.clone(),
    routes.clone(),
    my_id,
    tunnel_sink, // 你的 mpsc::Sender<Bytes>，接收封装好的 Frame(Tunnel)
    p2p_tunnel_core::tunnel::TunnelOptions::default(),
)?;
quic.spawn();
quic.connect_now(peer_id);
if quic.send_payload(peer_id, b"hello") {
    // 已送入可靠流
}
# Ok(()) }
```

入站循环示意：

```rust,no_run
# use p2p_tunnel_core::{Frame, Kind};
// let mut rx = plane.pool.take_inbound();
// while let Ok((data, path)) = rx.recv().await {
//     let Ok(frame) = Frame::new(data) else { continue };
//     match frame.kind()? {
//         Kind::Probe => { /* 用 auth::plain_ack 或 ack_frame 回复 */ }
//         Kind::Ack => { /* routes.insert_direct(...) */ }
//         Kind::Tunnel => feed.push(data, src),        // 喂给 QUIC
//         Kind::Kcp => kcp_feed.push(data, src),       // 喂给 KCP
//         Kind::App | Kind::Relay => { /* 你的载荷 */ }
//         _ => {}
//     }
// }
```

## 示例

- `cargo run --example discover` —— STUN 发现，打印本机网络档案。
- `cargo run --release --example footprint` —— 测量打洞引擎对路由器的发包压力（诊断工具）。

## 平台支持

仅支持 Windows x64（MSVC），其他平台不支持。

## 许可证

Apache License 2.0（[LICENSE-APACHE](LICENSE-APACHE)）。

除非你明确声明，否则有意提交以并入本作品的任何贡献，都应按上述许可授权，不附加任何额外条款或条件。
