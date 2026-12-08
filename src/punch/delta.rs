//! Hole-punching core: a **bounded two-role campaign** that never asks what
//! kind of NAT either side is behind.
//!
//! Why not classify. NAT classification cannot be trusted: a probe only learns
//! what the *probed* destinations reveal, a single reachable STUN server can
//! never disagree with itself, and plenty of CGNATs change behaviour under
//! load. So the schedule below consults [`NatKind`] nowhere. Each side simply
//! plays *both* halves of a punch every round, cheaply:
//!
//! * **hold** — one packet from each held socket (primaries + the fan-out tier)
//!   to the peer's *exact advertised* endpoints. Always the same `(src, dst)`
//!   tuples, so after the first round these only *refresh* NAT state instead of
//!   creating more. This is the half that helps when WE are the hard side: it
//!   parks `fanout+2` mappings for the peer's search to find.
//! * **seek** — a bounded walk of candidate ports around the peer's freshest
//!   known port, sent from socket 0 only (the socket whose mapping we
//!   advertised, hence the only one the peer aims at). This is the half that
//!   helps when the PEER is the hard side.
//!
//! Whichever side is actually hard, one of the two halves is the right move,
//! and the wrong half costs a few dozen packets. No role negotiation, no
//! classification, no prediction that has to be correct.
//!
//! Budget is the design constraint, not an afterthought. The previous engine
//! fanned every candidate port across every socket — ~34k packets *and ~34k new
//! NAT sessions* per round, which overflows a consumer router's conntrack table
//! and stalls the whole LAN (and, on a port-sequential NAT, churns the very
//! allocator the search depends on). Here a round is `fanout + 2 + SEEK_PER_ROUND`
//! packets, paced through one shared token bucket shared by every peer.
//!
//! Failure is expected to be slow, not fatal: a campaign runs hot for
//! [`CAMPAIGN`], then drops to [`COOL_HOLD_GAP`] keepalives and re-runs a full
//! campaign every [`CAMPAIGN_EVERY`], forever. Any fresh evidence (peer rejoin,
//! new advertised endpoint, a packet that got through) restarts it at once.
//! Server relay carries traffic the whole time, so a long tail costs latency,
//! never connectivity. Two destination-dependent NATs remain the honest ceiling:
//! both sides are then searching a moving target, and relay is the answer.

use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

use crate::nat::NatProfile;
use crate::punch::paths::SocketSlot;
use crate::transport::pool::UdpPool;

use super::{PunchJob, PunchKey};

// ---- budget ------------------------------------------------------------
// Every constant here is a cost ceiling first and a tuning knob second.

/// Gap between rounds while a campaign is hot.
/// Sized to 300ms for swift port search coverage without overloading routers.
const ROUND_GAP: Duration = Duration::from_millis(300);
/// Opening window with `hold` only: cone/LAN/IPv6 pairs connect inside one RTT,
/// and they must never pay for the fan-out tier or a port walk.
const HOLD_ONLY: Duration = Duration::from_millis(1500);
/// How long one hot campaign lasts before backing off to keepalives.
///
/// Sized so the walk reaches the widest offset a real NAT was measured to use
/// (+1918) before cooling — asserted in
/// `walk_reaches_the_offsets_real_nats_actually_used`. Lengthening this does
/// *not* raise the conntrack load: that is fixed by [`SEEK_PER_ROUND`] against
/// the NAT's idle timeout. It only sustains the same low rate for longer.
const CAMPAIGN: Duration = Duration::from_secs(45);
/// How often the fan-out tier re-sends to the peer's exact endpoints. These are
/// the same tuples every time, so this is pure keepalive: it only has to beat
/// the NAT's UDP idle timeout (30 s at the low end), not run every round.
/// Refreshing all 64 sockets twice a second was 128 pps of pointless traffic.
const HOLD_REFRESH: Duration = Duration::from_secs(2);
/// Keepalive cadence once a campaign has cooled: keeps the parked mappings and
/// the peer's pinhole alive so the *next* campaign starts from a warm path.
/// Kept at 1s (was 2s): the cool window is 75 of every 120 s — 62 % of wall
/// time — and at 2s the walk covered only 24 ports/s exactly when the peer's
/// real port had drifted and needed chasing (12-17 12:25→12:30: the peer's
/// advert settled, its port sat at +1139, and five and a half minutes of
/// mostly-cool pacing went by before the sweep reached it). A cooled round is
/// one second apart and still seeks [`SEEK_PER_ROUND`] candidates, so a
/// stalled peer advances about 64 new ports per second after the near-field
/// ring's repeats — most of the 300pps shared pacer stays unspent.
const COOL_HOLD_GAP: Duration = Duration::from_secs(1);
/// A cooled peer gets a fresh hot campaign this often, indefinitely.
const CAMPAIGN_EVERY: Duration = Duration::from_secs(120);
/// Candidate ports per round, before the per-peer fair share (see
/// [`seek_budget`]). Sized conservatively (64) to prevent overflowing
/// consumer router conntrack tables while sustaining rapid search (the
/// footprint measurement showed no loss at 82 pps; 96/round at the 300 ms hot
/// cadence stays inside the shared 300 pps pacer, which is the real safety
/// bound — the pacer, not this constant, decides what leaves the box).
///
/// Raised from 64 with [`WALK_CENTERS`]: the budget is split four ways now, so
/// 64 would have cut each centre's sweep rate to a quarter of what the 10-17
/// logs were running at.
const SEEK_PER_ROUND: usize = 96;
/// Floor for one peer's per-round seek budget when several peers search at
/// once (see [`seek_budget`]). It MUST exceed the near-field ring's fixed cost
/// (two centres x ±[`NEAR_RADIUS`] = 32 candidates): a smaller budget would be
/// consumed entirely by the ring, the outward `while out.len() < n` walk would
/// never advance, and answers at offsets beyond ±NEAR_RADIUS would be
/// unreachable in crowded rooms. 48 leaves the ring 32 and the walk 16.
const MIN_SEEK_PER_ROUND: usize = 48;
/// How far the walk may reach from a seed before wrapping.
/// Sized to 4096 so large carrier-NAT port spreads (e.g. +2940) can be reached.
const SEEK_RADIUS: u32 = 4096;
/// The anchor's near field, probed EVERY round (not once per sweep). The
/// 10-17 two-CGNAT logs show the inbound direction works only through a NAT
/// reverse-entry opened by our own outbound probe — i.e. the peer's packet
/// crosses only when its current source port was probed moments ago. The
/// peer's real port sits a handful off its stable advert (+5, +9, +36), so
/// the ring around the anchor must stay warm continuously; sweeping past it
/// once per ±4096 cycle left it cold for minutes at a time (13:53→13:58:
/// five minutes of churn before the walk drifted back onto +5).
const NEAR_RADIUS: u32 = 8;
/// Shared send rate across every peer, so a crowded room cannot multiply it.
const PACE_PPS: u32 = 300;
/// Packets handed to the socket between pacer checks.
const PACE_BATCH: usize = 8;
/// Confirmed ports remembered per peer as the freshest seeds.
const SEED_CAP: usize = 4;
/// How many advertised ports the outbound walk sweeps around at once.
///
/// The 10-17 20:19–20:27 session proved a single centre is not enough: the
/// peer advertised `[56845, 56837, 56435, 56765]` and answered from `56692`,
/// which is -153 from one advert, -73 from another, +257 from a third and +851
/// from the long-lived one. Walking a single centre spent eight minutes
/// covering ±4096 of a port we could not know was the right base, while the
/// answer sat a few hundred off a port we were already advertising.
///
/// Sweeping every advertised port (capped, so a chatty peer cannot dilute the
/// budget) covers the neighbourhood of all of them at once. The reachable
/// window per centre shrinks proportionally, which is the right trade: the
/// measured offsets cluster small (+5 / +9 / +36 / +59 / +202 / +470 / +533 /
/// -153 / +257 / +851), so breadth beats depth.
const WALK_CENTERS: usize = 4;
/// Advertised ports closer together than this share one walk centre — see
/// [`PeerModel::centers`].
const CENTER_MERGE_DIST: u32 = 256;
/// How long a port's persistence count survives without being re-advertised.
/// A primary mapping that flickers out of one advert (a reprobe race, a lost
/// update) keeps its count inside this window; only a port genuinely gone for
/// the whole window is forgotten. Mirrors the public-mapping vote window.
const PERSIST_WINDOW: Duration = Duration::from_secs(20);
/// Ceiling on remembered ports, so a peer cycling thousands of mint ports
/// cannot grow the table without bound. Stalest entries are dropped first.
const PERSIST_CAP: usize = 16;

/// Pending confirmed-port table cap (see [`DeltaPuncher::note_reachable_keyed`]).
const PENDING_CAP: usize = 64;
/// A pending confirmed port older than this is stale: the peer has surely
/// re-mapped since. Pruned lazily on insert.
const PENDING_TTL: Duration = Duration::from_secs(30);

/// Which halves of the punch this round should play.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Phase {
    /// Exact endpoints only — no fan-out tier, no port walk.
    HoldOnly,
    /// Both halves.
    HoldAndSeek,
}

/// Per-peer campaign state. Pure data plus scheduling logic, so the whole
/// schedule is testable without binding a socket.
#[derive(Debug, Clone)]
struct PeerModel {
    /// Candidate centres, freshest first: ports a packet actually arrived from,
    /// then the peer's advertised ports.
    seeds: Vec<u16>,
    /// The peer's advertised public endpoints; a change restarts the campaign.
    target: Vec<SocketAddr>,
    /// The peer's LAN and IPv6 endpoints as last seen. A change here (interface
    /// switch, new IPv6) is fresh evidence and bypasses the round gap, but it
    /// does NOT rearm the port model: seeds/persist track the public side only.
    lan_ipv6: (Vec<SocketAddr>, Option<SocketAddr>),
    /// When this model was created. ONLY the seek-free opening window is
    /// measured from here; the hot/cool cycle runs on `campaign_start`, which
    /// is phase-shifted per peer (see [`phase_offset`]).
    created: Instant,
    /// Start of the hot/cool cycle, backdated by a deterministic per-peer
    /// phase so a crowded room does not run every hot window at once.
    campaign_start: Instant,
    last_round: Option<Instant>,
    /// Last time the fan-out tier re-sent to the peer's exact endpoints.
    last_hold: Option<Instant>,
    rounds: u32,
    /// Walk position and the seed it is armed for.
    walk_cursor: u32,
    walk_center: Option<u16>,
    /// How far the walk had got around each centre we have used, so a peer that
    /// flips its advertised port back and forth resumes instead of restarting.
    /// Without this, a peer whose advert alternates between two values (the
    /// 10-15 22:17–22:24 logs: both sides flapped every ~30 s) rewinds the walk
    /// to 0 on every flip and never reaches a far offset at all.
    walk_progress: Vec<(u16, u32)>,
    /// When a packet from this peer last proved the path works.
    reached_at: Option<Instant>,
    /// The port a packet from this peer actually arrived from. On a NAT that
    /// maps per destination this is NOT the port the peer advertises — the
    /// 10-15 22:24:26 log reached the peer on 13803 while it advertised 28615,
    /// an offset of -14812 no walk would ever cover. Only the peer can tell us
    /// this value, so it is held open as a target of its own — the full
    /// address is kept (not just the port) because a multi-IP peer maps per
    /// destination, and pairing the proven port with the wrong IP would make
    /// every round send to a dead tuple.
    confirmed: Option<SocketAddr>,
    /// The walk's anchor: the peer's MOST PERSISTENT advertised port, not the
    /// freshest. On the 10-17 pair the peer's advert leads with its latest
    /// stall-mint (rotating every ~10-25 s) while its socket-0 mapping — the
    /// source of 99 % of its packets — persists unchanged. Centering the walk
    /// on the freshest seed chased the churning mint ports while the real
    /// sender drifted untouched near the stable one (13:53→13:58: five
    /// minutes). The anchor follows persistence; a proven packet (confirmed)
    /// always overrides it.
    anchor: Option<u16>,
    /// Advert-survival counter per port: a port re-advertised within
    /// [`PERSIST_WINDOW`] accumulates; one-shot mint ports expire with the
    /// window. `(port, count, last_seen)`.
    persist: Vec<(u16, u32, Instant)>,
}

impl PeerModel {
    fn new(
        now: Instant,
        target: Vec<SocketAddr>,
        lan_ipv6: (Vec<SocketAddr>, Option<SocketAddr>),
        key: PunchKey,
    ) -> Self {
        let seeds = target.iter().map(|a| a.port()).filter(|p| *p != 0).collect();
        let anchor = target.iter().map(|a| a.port()).find(|p| *p != 0);
        let persist = target
            .iter()
            .map(|a| a.port())
            .filter(|p| *p != 0)
            .map(|p| (p, 1, now))
            .collect();
        Self {
            seeds,
            target,
            lan_ipv6,
            created: now,
            campaign_start: now.checked_sub(phase_offset(key)).unwrap_or(now),
            last_round: None,
            last_hold: None,
            rounds: 0,
            walk_cursor: 0,
            walk_center: None,
            walk_progress: Vec::new(),
            reached_at: None,
            confirmed: None,
            anchor,
            persist,
        }
    }

    /// Adopt a newly advertised endpoint: add it as a candidate and re-park the
    /// held mappings. Deliberately NOT a restart — see the body.
    fn rearm(&mut self, target: Vec<SocketAddr>, now: Instant) {
        let ports: Vec<u16> = target.iter().map(|a| a.port()).filter(|p| *p != 0).collect();
        for &p in &ports {
            push_seed(&mut self.seeds, p);
            match self.persist.iter_mut().find(|(q, _, _)| *q == p) {
                Some(e) => {
                    e.1 += 1;
                    e.2 = now;
                }
                None => self.persist.push((p, 1, now)),
            }
        }
        // Time-window decay, not per-advert presence: a primary that flickers
        // out of ONE re-advert keeps its count. The old retain-on-absence reset
        // a flapping primary every cycle, so a steady mint port out-persisted
        // the real sender and stole the anchor.
        self.persist.retain(|(p, _, seen)| {
            ports.contains(p) || now.saturating_duration_since(*seen) < PERSIST_WINDOW
        });
        if self.persist.len() > PERSIST_CAP {
            self.persist.sort_by_key(|(_, _, seen)| *seen);
            let excess = self.persist.len() - PERSIST_CAP;
            self.persist.drain(..excess);
        }
        self.target = target;
        // Anchor re-election: keep the current anchor while the peer keeps
        // advertising it OR it was re-seen inside the persistence window (a
        // flickering primary is still the port the peer actually sends from);
        // otherwise fall to the most persistent port still on offer. A proven
        // port is set by observe_confirmed, not here.
        let anchor_alive = self.anchor.is_some_and(|a| {
            ports.contains(&a)
                || self.persist.iter().any(|(q, _, seen)| {
                    *q == a && now.saturating_duration_since(*seen) < PERSIST_WINDOW
                })
        });
        if !anchor_alive {
            self.anchor = ports
                .iter()
                .max_by_key(|p| {
                    self.persist
                        .iter()
                        .find(|(q, _, _)| q == *p)
                        .map(|(_, c, _)| *c)
                        .unwrap_or(0)
                })
                .copied();
        }
        // The campaign clock is NOT reset here. It tracks the peer relationship,
        // and a genuine rejoin already clears the whole model through
        // `reset_key`. Resetting on every re-advertisement dropped the engine
        // back into the seek-free opening window each time, and a peer behind a
        // destination-dependent NAT re-advertises constantly — 1.5 s of every
        // ~5 s was spent not searching.
        //
        // The walk keeps its per-centre progress too (see `walk_progress`).
        // A fresh advert means the peer's NAT may hold none of our old
        // mappings, so re-park them at once.
        self.last_hold = None;
    }

    /// Whether the fan-out tier is due to re-park its mappings.
    fn hold_due(&self, now: Instant) -> bool {
        self.last_hold
            .is_none_or(|t| now.saturating_duration_since(t) >= HOLD_REFRESH)
    }

    /// Hot for the first [`CAMPAIGN`] of every [`CAMPAIGN_EVERY`] cycle, cool in
    /// between, forever — a punch that has not succeeded yet is never given up
    /// on, it is only made cheap.
    fn hot(&self, now: Instant) -> bool {
        let age = now.saturating_duration_since(self.campaign_start).as_millis();
        age % CAMPAIGN_EVERY.as_millis() < CAMPAIGN.as_millis()
    }

    fn phase(&self, now: Instant) -> Phase {
        // Only the opening window is seek-free (a cone/LAN pair must not pay for
        // the walk). After that the walk NEVER stops — it only slows down.
        //
        // It used to stop for the whole cool window, i.e. 75 of every 120 s had
        // `seek=0`, which cut the effective search rate to a third and is the
        // main reason the 10-16 08:26 session needed 405 rounds / 19 min. The
        // footprint measurement says seeking is free (0/25 loss at 82 pps
        // against 13/14 at the old engine's 18,923 pps), so stopping bought
        // nothing.
        if now.saturating_duration_since(self.created) < HOLD_ONLY {
            return Phase::HoldOnly;
        }
        Phase::HoldAndSeek
    }

    /// Round spacing. `hot` now only controls the *pace*, never whether the
    /// walk runs: a hot window sweeps the whole [`SEEK_RADIUS`], then the pace
    /// drops but the search continues.
    fn gap(&self, now: Instant) -> Duration {
        if self.hot(now) {
            ROUND_GAP
        } else {
            COOL_HOLD_GAP
        }
    }

    fn is_due(&self, now: Instant) -> bool {
        match self.last_round {
            None => true,
            Some(t) => now.saturating_duration_since(t) >= self.gap(now),
        }
    }

    /// Whether `punch` should actually run a round now: the normal schedule
    /// gate, plus a bypass when the peer re-advertised (fresh evidence — the
    /// engine's `is_punch_due` promised an immediate round, so the gap gate
    /// must not swallow it).
    fn round_due(&self, now: Instant, target_changed: bool) -> bool {
        target_changed || self.is_due(now)
    }

    /// Fold in the address a packet actually arrived from — the best possible
    /// centre for the next walk. A proven address always becomes the anchor:
    /// it is where the peer demonstrably sends from, outranking any persistence
    /// heuristic.
    fn observe_confirmed(&mut self, addr: SocketAddr, now: Instant) {
        // The walk re-centres on this port via `next_seek_ports`, which parks
        // the old centre's progress first.
        self.seed_confirmed(addr);
        self.reached_at = Some(now);
    }

    /// Adopt a confirmed address that was heard BEFORE this model existed (see
    /// `DeltaPuncher::pending_confirmed`): it becomes the search centre, but it
    /// does not count as "reached now" — the evidence predates this round, so
    /// it must not short-circuit the first seek the way `observe_confirmed`
    /// legitimately does for fresh traffic.
    fn seed_confirmed(&mut self, addr: SocketAddr) {
        let port = addr.port();
        if port == 0 {
            return;
        }
        self.confirmed = Some(addr);
        push_seed(&mut self.seeds, port);
        self.anchor = Some(port);
    }

    /// The next `n` candidate ports. Layout per round: seeds lead the very
    /// first batch of a sweep; then the top TWO centres' ±NEAR_RADIUS rings
    /// EVERY round (NAT reverse-entry warmth — the peer's packet crosses only
    /// if we probed its current port moments ago, and its real port sits a
    /// handful off a stable advert in the common case); then the outward walk
    /// resumes from its parked cursor, round-robined over up to [`WALK_CENTERS`]
    /// advertised ports for the long-tail drift.
    /// The ports the walk sweeps around, in priority order: the anchor (a
    /// proven port if we have one, otherwise the most persistent advert), then
    /// the rest of the peer's advertised ports, then older seeds.
    ///
    /// Two adverts closer together than [`CENTER_MERGE_DIST`] are one centre:
    /// their neighbourhoods overlap almost completely, so walking both would
    /// spend the budget re-probing ports the other already covered (the real
    /// 58238 / 58288 pair is 50 apart — half of a round was duplicated before
    /// this merge).
    fn centers(&self) -> Vec<u16> {
        let mut candidates: Vec<u16> = Vec::new();
        if let Some(c) = self.anchor.or_else(|| self.seeds.first().copied()) {
            candidates.push(c);
        }
        for p in self.target.iter().map(|a| a.port()).filter(|p| *p != 0) {
            push_unique(&mut candidates, p);
        }
        for &s in &self.seeds {
            push_unique(&mut candidates, s);
        }
        let mut out: Vec<u16> = Vec::with_capacity(WALK_CENTERS);
        for p in candidates {
            if out.len() >= WALK_CENTERS {
                break;
            }
            let near = out
                .iter()
                .any(|c| (i32::from(*c) - i32::from(p)).abs() <= CENTER_MERGE_DIST as i32);
            if !near {
                out.push(p);
            }
        }
        out
    }

    /// The outward-walk cursor for one centre. The primary lives in
    /// `walk_cursor`; every other centre is parked in `walk_progress`.
    fn cursor_of(&self, c: u16) -> u32 {
        if self.walk_center == Some(c) {
            return self.walk_cursor;
        }
        self.walk_progress
            .iter()
            .find(|(x, _)| *x == c)
            .map_or(0, |(_, v)| *v)
    }

    fn set_cursor(&mut self, c: u16, v: u32) {
        if self.walk_center == Some(c) {
            self.walk_cursor = v;
            return;
        }
        match self.walk_progress.iter_mut().find(|(x, _)| *x == c) {
            Some(slot) => slot.1 = v,
            None => self.walk_progress.push((c, v)),
        }
        if self.walk_progress.len() > WALK_CENTERS * 2 {
            self.walk_progress.remove(0);
        }
    }

    fn next_seek_ports(&mut self, n: usize) -> Vec<u16> {
        let centers = self.centers();
        let Some(&primary) = centers.first() else {
            return Vec::new();
        };
        if self.walk_center != Some(primary) {
            // Park the old centre's cursor and restore this one's, so flipping
            // between two advertised ports costs nothing.
            if let Some(old) = self.walk_center {
                match self.walk_progress.iter_mut().find(|(c, _)| *c == old) {
                    Some(slot) => slot.1 = self.walk_cursor,
                    None => self.walk_progress.push((old, self.walk_cursor)),
                }
                if self.walk_progress.len() > WALK_CENTERS * 2 {
                    self.walk_progress.remove(0);
                }
            }
            self.walk_cursor = self.cursor_of(primary);
            self.walk_center = Some(primary);
        }
        let mut out = Vec::with_capacity(n);
        // Seeds themselves are the highest-confidence candidates, and the
        // advertised port is the one a cone peer actually answers on. Emitted
        // at sweep start only — the near-field ring below already re-covers
        // the anchor's close neighbourhood every round.
        if self.walk_cursor == 0 {
            for &s in self.seeds.iter().take(SEED_CAP) {
                push_unique(&mut out, s);
            }
        }
        // Near field, every round: the top TWO centres' ±1..=NEAR_RADIUS rings.
        // Repeat coverage is deliberate — the outbound probe is what keeps the
        // NAT reverse-entry for that peer port warm; visiting once per sweep
        // left it cold for minutes (see NEAR_RADIUS). The second centre earns
        // its ring because the peer's real port sits a handful off ANY stable
        // advert, not only the anchor: the 20:19 log answered +851 from the
        // long-lived advert while the anchor was a churning mint port.
        for &c in centers.iter().take(2) {
            for d in 1..=NEAR_RADIUS {
                if let Some(p) = shifted(c, d as i32) {
                    push_unique(&mut out, p);
                }
                if let Some(p) = shifted(c, -(d as i32)) {
                    push_unique(&mut out, p);
                }
            }
        }
        // Round-robin whatever is left over every centre (see WALK_CENTERS):
        // each advertised port is a plausible base for the peer's real source
        // port, and the 20:19 log shows the answer can be a few hundred off
        // any one of them.
        let mut i = 0usize;
        let mut guard = 0usize;
        while out.len() < n && guard < n * 4 {
            guard += 1;
            let c = centers[i % centers.len()];
            i += 1;
            let cur = self.cursor_of(c);
            let (off, exhausted) = walk_offset(cur);
            if exhausted {
                self.set_cursor(c, 0); // wrap and sweep again
                continue;
            }
            self.set_cursor(c, cur + 1);
            if let Some(p) = shifted(c, off) {
                push_unique(&mut out, p);
            }
        }
        out
    }
}

/// Symmetric outward walk offset of step `i`: `+1, -1, +2, -2, +3, -3, ...`,
/// capped at [`SEEK_RADIUS`] in both directions.
/// Symmetric interleaving prevents negative offset NAT port allocations (e.g. -290)
/// from being starved by a heavy upward bias.
fn walk_offset(i: u32) -> (i32, bool) {
    let step = (i / 2) + 1;
    if step > SEEK_RADIUS {
        return (0, true);
    }
    if i.is_multiple_of(2) {
        (step as i32, false)
    } else {
        (-(step as i32), false)
    }
}

fn shifted(port: u16, delta: i32) -> Option<u16> {
    let v = i64::from(port) + i64::from(delta);
    // Below 1024 is reserved space no NAT hands out as a mapping.
    (1024..=65535).contains(&v).then_some(v as u16)
}

/// Deterministic hot-window phase for one peer in `0..CAMPAIGN_EVERY`.
///
/// Every model used to start its hot/cool cycle at creation time, and the
/// roster arrives in one burst, so a crowded room ran every hot phase at once
/// (all peers fighting over one shared pacer) and then idled through every
/// cool phase together. SplitMix64 over the stable key spreads the phases out;
/// the same key always lands on the same offset, so behaviour stays
/// reproducible across rounds and restarts of the model.
fn phase_offset(key: PunchKey) -> Duration {
    let mut x = key.bits() ^ 0x9E37_79B9_7F4A_7C15;
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;
    Duration::from_millis(x % (CAMPAIGN_EVERY.as_millis() as u64))
}

/// Candidate ports one peer may spend per round: [`SEEK_PER_ROUND`] divided
/// fairly across the peers that are still searching.
///
/// The pacer bounds the *sum* of all peers (300 pps), not each peer. With every
/// peer asking for a full 96-port round, a round of each peer costs ~0.33 s of
/// that shared budget, so a room with N unfound peers stretched every peer's
/// round interval to N×0.33 s and shrank the hot-window coverage to a fraction
/// of [`SEEK_RADIUS`] (the 10-16 log's 405 rounds / 19 min is this effect at
/// work). Shrinking the round instead keeps each peer's *cadence* at the
/// designed 300 ms while the engines share one fixed packet budget.
fn seek_budget(active: usize) -> usize {
    (SEEK_PER_ROUND / active.max(1)).max(MIN_SEEK_PER_ROUND)
}

fn push_unique(v: &mut Vec<u16>, x: u16) {
    if x != 0 && !v.contains(&x) {
        v.push(x);
    }
}

/// Push to the front, newest-first, deduped and capped.
fn push_seed(v: &mut Vec<u16>, x: u16) {
    v.retain(|&p| p != x);
    v.insert(0, x);
    v.truncate(SEED_CAP);
}

/// The model key for a job: the caller's stable identity when provided,
/// otherwise one derived from the advertised primary endpoint (legacy).
fn job_key(info: &PunchJob, primary: SocketAddr) -> PunchKey {
    info.key.unwrap_or_else(|| PunchKey::of_addr(primary))
}

/// One token bucket for the whole engine: the per-peer plans are bounded, and
/// this bounds their *sum* so a crowded room cannot multiply the send rate.
#[derive(Clone)]
struct Pacer {
    next_free: Arc<Mutex<Instant>>,
}

impl Pacer {
    fn new() -> Self {
        Self { next_free: Arc::new(Mutex::new(Instant::now())) }
    }

    /// Reserve `n` packet slots and return how long the caller must wait.
    fn reserve(&self, n: usize) -> Duration {
        let cost = Duration::from_micros(1_000_000 / u64::from(PACE_PPS)) * n as u32;
        let now = Instant::now();
        let mut slot = self.next_free.lock();
        // A long idle gap must not bank credit for an unbounded burst.
        let start = (*slot).max(now);
        *slot = start + cost;
        start.saturating_duration_since(now)
    }

    async fn gate(&self, n: usize) {
        let wait = self.reserve(n);
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
    }
}

/// The punch engine. Cheap to clone (all state behind `Arc`).
#[derive(Clone)]
pub struct DeltaPuncher {
    models: Arc<Mutex<HashMap<PunchKey, PeerModel>>>,
    /// Confirmed addresses heard from a peer BEFORE a model existed for it. The
    /// peer's real source address is the best possible search centre, and the
    /// inbound that proves it can arrive before our first round runs; parking
    /// it here lets that first round aim correctly instead of at the advert.
    pending_confirmed: Arc<Mutex<HashMap<PunchKey, (SocketAddr, Instant)>>>,
    udp: Arc<UdpPool>,
    pacer: Pacer,
}

impl DeltaPuncher {
    pub fn new(udp: Arc<UdpPool>) -> Self {
        Self {
            models: Arc::new(Mutex::new(HashMap::new())),
            pending_confirmed: Arc::new(Mutex::new(HashMap::new())),
            udp,
            pacer: Pacer::new(),
        }
    }

    /// Whether a round should fire now. Callers check this before logging or
    /// signalling so a 1 s driver tick does not emit work the engine will drop.
    pub fn is_punch_due(&self, info: &PunchJob) -> bool {
        let Some(peer) = info.peer_nat_info.primary() else {
            return false;
        };
        let key = job_key(info, peer);
        let models = self.models.lock();
        match models.get(&key) {
            None => true,
            Some(m) => {
                // Fresh endpoint evidence (re-advertised public, or a new LAN/
                // IPv6 endpoint) means go now.
                m.target != info.peer_nat_info.public_endpoints()
                    || m.lan_ipv6.0 != info.peer_nat_info.lan_endpoints()
                    || m.lan_ipv6.1 != info.peer_nat_info.ipv6_endpoint()
                    || m.is_due(Instant::now())
            }
        }
    }

    /// Run one round: refresh the held mappings, then (past the opening window)
    /// walk a bounded slice of candidate ports.
    pub async fn punch(&self, buf: &[u8], info: PunchJob) -> io::Result<()> {
        let Some(primary) = info.peer_nat_info.primary() else {
            return Ok(());
        };
        let key = job_key(&info, primary);
        let nat = info.peer_nat_info;
        let pubs: Vec<SocketAddr> = nat
            .public_endpoints()
            .iter()
            .filter(|a| a.port() != 0)
            .copied()
            .collect();

        let (phase, seek, refresh_hold, confirmed, round, start) = {
            let now = Instant::now();
            let mut models = self.models.lock();
            // Peers still searching, counted before this round's entry is
            // touched: the fair share is sized by how many campaigns compete
            // for the one shared pacer (see `seek_budget`). A newcomer counts
            // from its next round.
            let active = models
                .values()
                .filter(|mm| mm.reached_at.is_none())
                .count()
                .max(1);
            let m = models.entry(key).or_insert_with(|| {
                PeerModel::new(
                    now,
                    nat.public_endpoints().to_vec(),
                    (nat.lan_endpoints().to_vec(), nat.ipv6_endpoint()),
                    key,
                )
            });
            // Confirmed evidence heard before this model existed: adopt it as
            // the first search centre (see `note_reachable_keyed`).
            if let Some((addr, _)) = self.pending_confirmed.lock().remove(&key) {
                m.seed_confirmed(addr);
            }
            let public_changed = m.target != nat.public_endpoints();
            if public_changed {
                m.rearm(nat.public_endpoints().to_vec(), now);
            }
            // Fresh endpoint evidence (a re-advertised public endpoint, a new
            // LAN address, or a new IPv6) means punch NOW, bypassing the round
            // gap. The campaign clock and walk progress survive — a re-advert
            // re-aims, it does not restart (see `rearm` and the flapping-advert
            // test). LAN/IPv6 changes only refresh the stored tuple: the port
            // model tracks the public side.
            let lan_ipv6 = (nat.lan_endpoints().to_vec(), nat.ipv6_endpoint());
            let endpoints_changed = public_changed || m.lan_ipv6 != lan_ipv6;
            if endpoints_changed {
                m.lan_ipv6 = lan_ipv6;
            }
            if !m.round_due(now, endpoints_changed) {
                return Ok(());
            }
            m.last_round = Some(now);
            m.rounds += 1;
            let phase = m.phase(now);
            let seek = match phase {
                Phase::HoldOnly => Vec::new(),
                Phase::HoldAndSeek => m.next_seek_ports(seek_budget(active)),
            };
            let refresh_hold = phase == Phase::HoldAndSeek && m.hold_due(now);
            if refresh_hold {
                m.last_hold = Some(now);
            }
            // Observability: which ports the walk is centred on, and how far
            // each has been swept. Without this the only evidence after a slow
            // punch is the final offset, which cannot distinguish "the walk
            // never got there" from "the answer was never in range".
            if m.rounds <= 3 || m.rounds.is_multiple_of(20) {
                log::info!(
                    "punch round #{} to {primary}: centers={:?} primary_cursor={} confirmed={:?}",
                    m.rounds,
                    m.centers(),
                    m.walk_cursor,
                    m.confirmed
                );
            }
            (phase, seek, refresh_hold, m.confirmed, m.rounds, now)
        };

        // A proven address is a target in its own right, not just a walk
        // centre: on a per-destination NAT the peer's advertised port and the
        // port it actually reaches us from are two different mappings. The
        // full proven address is used as-is — pairing its port with every
        // public IP would send to tuples that map nowhere on a multi-IP peer.
        let mut pubs = pubs;
        if let Some(addr) = confirmed {
            if !pubs.contains(&addr) {
                pubs.push(addr);
            }
        }

        if round <= 3 || round % 20 == 0 {
            log::info!(
                "punch round #{round} to {primary}: {phase:?}, exact={} seek={} hold_refresh={refresh_hold} (pace {PACE_PPS}/s)",
                pubs.len(),
                seek.len()
            );
        }
        self.drive(buf, &nat, &pubs, &seek, refresh_hold, key, start).await
    }

    /// Feedback hook: an inbound packet from `peer` arrived at `confirmed`.
    pub fn note_reachable(&self, peer: SocketAddr, confirmed: SocketAddr) {
        self.note_reachable_keyed(PunchKey::of_addr(peer), peer, confirmed);
    }

    /// Keyed form of [`Self::note_reachable`] for callers that pin the model to
    /// a stable peer identity (see [`PunchKey`]).
    pub fn note_reachable_keyed(&self, key: PunchKey, peer: SocketAddr, confirmed: SocketAddr) {
        let port = confirmed.port();
        if port == 0 {
            return;
        }
        let mut models = self.models.lock();
        // Only an existing campaign learns directly: a stray packet must not
        // create one. Evidence heard before the campaign exists is parked and
        // adopted by the first `punch` that creates the model — the peer's real
        // source address is the best search centre, and dropping it would aim
        // the first rounds at the advertised port instead.
        let Some(m) = models.get_mut(&key) else {
            let mut pending = self.pending_confirmed.lock();
            pending.insert(key, (confirmed, Instant::now()));
            if pending.len() > PENDING_CAP {
                pending.retain(|_, (_, at)| at.elapsed() < PENDING_TTL);
            }
            return;
        };
        let first = m.reached_at.is_none();
        let advertised = m.target.first().map(|a| a.port());
        m.observe_confirmed(confirmed, Instant::now());
        if first {
            log::info!(
                "punch reached {peer} on port {} (advertised {:?}, offset {}) after {} round(s)",
                port,
                advertised,
                advertised.map_or(0, |a| i32::from(port) - i32::from(a)),
                m.rounds
            );
        }
    }

    /// Restart the campaign for every model aimed at `peer`.
    pub fn reset_peer(&self, peer: SocketAddr) {
        self.models.lock().retain(|k, m| {
            *k != PunchKey::of_addr(peer) && !m.target.contains(&peer)
        });
    }

    /// Restart the campaign for one stable peer identity. Callers key their
    /// models by logical peer id, so this is what a rejoin must call —
    /// [`Self::reset_peer`] can only match an endpoint-keyed model.
    pub fn reset_key(&self, key: PunchKey) {
        self.models.lock().remove(&key);
    }

    #[allow(clippy::too_many_arguments)] // one call site; every argument is a punch-plan input
    async fn drive(
        &self,
        buf: &[u8],
        nat: &NatProfile,
        pubs: &[SocketAddr],
        seek: &[u16],
        refresh_hold: bool,
        key: PunchKey,
        start: Instant,
    ) -> io::Result<()> {
        let mgr = &self.udp;

        // 1) IPv6 and same-LAN: routable end to end, so one packet is a probe,
        //    not a punch. Cheapest possible first move.
        if mgr.has_v6() {
            if let Some(v6) = nat.ipv6_endpoint() {
                self.pacer.gate(1).await;
                let _ = mgr.send_v6(buf, v6);
            }
        }
        let lan = nat.lan_endpoints();
        if !lan.is_empty() {
            self.pacer.gate(lan.len() * mgr.primary_v4_count()).await;
            mgr.send_v4_all(buf, lan);
        }

        if pubs.is_empty() {
            return Ok(()); // nothing public to hold open or search around
        }

        // 2) hold — the peer's exact advertised endpoints. The primaries send
        //    every round (that is the cone happy path, and the only thing the
        //    opening window pays for); the fan-out tier only needs to beat the
        //    NAT idle timeout, so it refreshes on HOLD_REFRESH.
        self.pacer.gate(pubs.len() * mgr.primary_v4_count()).await;
        mgr.send_v4_all(buf, pubs);
        if seek.is_empty() {
            return Ok(());
        }
        if refresh_hold {
            let _ = mgr.widen();
            for &addr in pubs {
                self.pacer.gate(mgr.held_socket_count()).await;
                mgr.send_fanout(buf, addr);
            }
        }

        // 3) seek — candidate ports from socket 0 only. That is the socket whose
        //    mapping we advertised, so it is the only one the peer aims at;
        //    searching from the others would just burn NAT sessions for nothing.
        let ips = nat.public_ips();
        for chunk in seek.chunks(PACE_BATCH) {
            if self.reached_since(key, start) {
                break; // the path opened mid-round; stop spending
            }
            self.pacer.gate(chunk.len() * ips.len()).await;
            for &port in chunk {
                for &ip in &ips {
                    let addr = SocketAddr::V4(SocketAddrV4::new(ip, port));
                    let _ = mgr.send_on(SocketSlot::Udp(0), buf, addr);
                }
            }
        }
        Ok(())
    }

    /// Whether a packet from this peer arrived since the round began.
    fn reached_since(&self, key: PunchKey, start: Instant) -> bool {
        self.models
            .lock()
            .get(&key)
            .and_then(|m| m.reached_at)
            .is_some_and(|t| t >= start)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(port: u16) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(std::net::Ipv4Addr::new(1, 2, 3, 4), port))
    }

    fn model(port: u16) -> PeerModel {
        let now = Instant::now();
        let mut m = PeerModel::new(
            now,
            vec![v4(port)],
            (Vec::new(), None),
            PunchKey::of_id(u32::from(port)),
        );
        // Tests drive the hot/cool cycle explicitly: pin the phase so the
        // deterministic per-peer stagger does not shift the schedule under them.
        m.campaign_start = now;
        m
    }

    #[test]
    fn walk_climbs_four_up_per_step_down_and_ends() {
        let offs: Vec<i32> = (0..10).map(|i| walk_offset(i).0).collect();
        assert_eq!(offs, vec![1, -1, 2, -2, 3, -3, 4, -4, 5, -5]);
        // Bounded: the reach is the cap, so the walk must terminate.
        let (_, exhausted) = walk_offset(SEEK_RADIUS * 2 + 10);
        assert!(exhausted, "walk must report exhaustion, not run forever");
    }

    #[test]
    fn seek_leads_with_seeds_then_resumes_and_stays_in_budget() {
        let mut m = model(55200);
        let first = m.next_seek_ports(SEEK_PER_ROUND);
        assert_eq!(first[0], 55200, "advertised port is the first candidate");
        assert!(first.len() <= SEEK_PER_ROUND);
        assert!(first.contains(&55201) && first.contains(&55199));
        // Next round: the ±NEAR_RADIUS ring repeats BY DESIGN (reverse-entry
        // warmth), but the outward walk must keep advancing past the ring.
        let ring: Vec<u16> = (1..=NEAR_RADIUS as i32)
            .flat_map(|d| [shifted(55200, d), shifted(55200, -d)])
            .flatten()
            .collect();
        let second = m.next_seek_ports(SEEK_PER_ROUND);
        assert!(
            second.iter().any(|p| !first.contains(p) || !ring.contains(p)),
            "the outward walk must keep advancing"
        );
        assert!(
            second.contains(&55201),
            "the near-field ring stays warm every round (see NEAR_RADIUS)"
        );
        // A confirmed port re-centres the walk (the observed +43 case).
        m.observe_confirmed(v4(55243), Instant::now());
        assert_eq!(m.next_seek_ports(4)[0], 55243);
    }

    /// The 10-15 22:17–22:24 case: a peer behind a per-destination NAT races two
    /// STUN servers in its own reprobe and re-advertises an *alternating* port
    /// every ~30 s. Each flip must cost nothing — no campaign restart, no rewound
    /// walk — or a far offset is never reached.
    #[test]
    fn flapping_advert_resumes_the_walk_instead_of_restarting() {
        let now = Instant::now();
        let mut m = model(58238);
        m.created = now - HOLD_ONLY - Duration::from_secs(5);
        m.rounds = 40;
        let first = m.next_seek_ports(SEEK_PER_ROUND);
        let far = m.next_seek_ports(SEEK_PER_ROUND);
        let cursor_at_a = m.walk_cursor;
        assert!(cursor_at_a > 0);

        // No re-advertisement restarts the campaign — not even the first
        // sighting of a port. A real rejoin is handled by `reset_key` instead.
        m.rearm(vec![v4(58288)], Instant::now());
        assert_eq!(m.rounds, 40, "a re-advert must never restart the campaign");
        assert_eq!(m.phase(now), Phase::HoldAndSeek, "nor drop back to hold-only");
        let b_ports = m.next_seek_ports(SEEK_PER_ROUND);
        // 58238/58288 are 50 apart, so they merge into ONE walk centre. The
        // persistence window keeps the anchor on the port the peer has been
        // sending from (58238) across the flicker instead of chasing the latest
        // advert; the new port stays a candidate and the merged centre still
        // sweeps its neighbourhood.
        assert!(m.seeds.contains(&58288), "the new advert stays a candidate");
        assert_eq!(m.anchor, Some(58238), "a flicker must not steal the anchor");
        assert!(!b_ports.is_empty());

        m.rearm(vec![v4(58238)], Instant::now());
        assert_eq!(m.rounds, 40, "a flip back must not restart the campaign");
        let resumed = m.next_seek_ports(SEEK_PER_ROUND);
        // The ±NEAR_RADIUS ring around the anchor repeats every round by
        // design (warmth); the outward walk is what must resume. Resumption is
        // asserted on the cursor, not on "no port repeats": the walk now
        // round-robins several centres (WALK_CENTERS) and 58238/58288 are only
        // 50 apart, so the second centre's neighbourhood legitimately
        // overlaps the first one's.
        assert!(
            m.walk_cursor > cursor_at_a,
            "the outward walk must resume past {cursor_at_a}, got {}",
            m.walk_cursor
        );
        let ring: Vec<u16> = (1..=NEAR_RADIUS as i32)
            .flat_map(|d| [shifted(58238, d), shifted(58238, -d)])
            .flatten()
            .collect();
        assert!(
            resumed.iter().any(|p| ring.contains(p)),
            "the near-field ring stays warm every round"
        );
        let fresh = resumed
            .iter()
            .filter(|p| !first.contains(p) && !far.contains(p) && !b_ports.contains(p))
            .count();
        assert!(
            fresh > SEEK_PER_ROUND / 2,
            "most of a resumed round must be ground not covered before, got {fresh}"
        );
        m.rearm(vec![v4(58288)], Instant::now());
        assert_eq!(m.rounds, 40, "and neither does flipping forward again");
    }

    /// [`WALK_CENTERS`]: every advertised port is a plausible base for the
    /// peer's real source port, so the walk must sweep all of them at once.
    /// The 10-17 20:19 session is the counterexample for a single centre: the
    /// peer advertised `[56845, 56837, 56435, 56765]` and answered from 56692 —
    /// -153 off one advert, -73 off another, +257 off a third, +851 off the
    /// long-lived one. One centre spent 740 rounds / 8m18s on the wrong base.
    #[test]
    fn walk_sweeps_every_advertised_port_not_just_one() {
        let centers = [56000u16, 57000, 58000, 59000];
        let mut m = PeerModel::new(
            Instant::now(),
            centers.iter().map(|p| v4(*p)).collect(),
            (Vec::new(), None),
            PunchKey::of_id(1),
        );
        let mut swept: Vec<Vec<u16>> = vec![Vec::new(); centers.len()];
        for _ in 0..40 {
            for p in m.next_seek_ports(SEEK_PER_ROUND) {
                for (i, c) in centers.iter().enumerate() {
                    if (i32::from(p) - i32::from(*c)).abs() <= 512 {
                        push_unique(&mut swept[i], p);
                    }
                }
            }
        }
        for (i, s) in swept.iter().enumerate() {
            assert!(
                s.len() > 400,
                "centre {}: only {} ports swept in 40 rounds",
                centers[i],
                s.len()
            );
        }
    }

    /// The top TWO centres keep a warm ±NEAR_RADIUS ring every round, and the
    /// round still fits the SEEK_PER_ROUND budget (the walk gives up a slice to
    /// the second ring — breadth of warmth beats depth of sweep).
    #[test]
    fn near_rings_cover_top_two_centres_within_budget() {
        let now = Instant::now();
        let mut m = PeerModel::new(
            now,
            vec![v4(56000), v4(58000)],
            (Vec::new(), None),
            PunchKey::of_id(1),
        );
        m.campaign_start = now - HOLD_ONLY - Duration::from_secs(1);
        assert_eq!(m.centers().len(), 2, "2000 apart must stay two centres");
        for _ in 0..10 {
            let ports = m.next_seek_ports(SEEK_PER_ROUND);
            assert!(ports.len() <= SEEK_PER_ROUND, "round must stay inside the budget");
            for c in [56000u16, 58000] {
                for d in 1..=NEAR_RADIUS as i32 {
                    assert!(ports.contains(&shifted(c, d).unwrap()), "centre {c} +{d} cold");
                    assert!(ports.contains(&shifted(c, -d).unwrap()), "centre {c} -{d} cold");
                }
            }
        }
    }

    /// A primary mapping that flickers out of one re-advert keeps its
    /// persistence count and its anchor inside PERSIST_WINDOW; only a port
    /// gone for the whole window is forgotten. The old per-advert retain reset
    /// the flapping primary every cycle and let a steady mint port steal the
    /// anchor.
    #[test]
    fn flickering_primary_keeps_persistence_and_anchor() {
        let now = Instant::now();
        let mut m = PeerModel::new(
            now,
            vec![v4(50000)],
            (Vec::new(), None),
            PunchKey::of_id(1),
        );
        for _ in 0..5 {
            m.rearm(vec![v4(50000), v4(50001)], now);
        }
        // The primary flickers out of one advert; only the mint is on offer.
        m.rearm(vec![v4(50001)], now);
        let primary_count = m
            .persist
            .iter()
            .find(|(p, _, _)| *p == 50000)
            .map(|(_, c, _)| *c)
            .unwrap_or(0);
        assert!(primary_count >= 5, "a one-advert flicker must not reset the count");
        assert_eq!(m.anchor, Some(50000), "the flickering primary keeps the anchor");
        // Once the window lapses with no re-advert, the port is forgotten.
        let later = now + PERSIST_WINDOW + Duration::from_secs(1);
        m.rearm(vec![v4(50001)], later);
        assert!(
            m.persist.iter().all(|(p, _, _)| *p != 50000),
            "a port gone for the whole window is forgotten"
        );
        assert_eq!(m.anchor, Some(50001), "the anchor falls to the surviving port");
    }

    /// The 10-15 22:24:26 line: reached on 13803 while the peer advertised
    /// 28615. A per-destination NAT gives one socket several public ports, so
    /// the proven one has to be held open on its own.
    #[test]
    fn confirmed_port_is_remembered_as_its_own_target() {
        let mut m = model(28615);
        assert_eq!(m.confirmed, None);
        m.observe_confirmed(v4(13803), Instant::now());
        assert_eq!(
            m.confirmed,
            Some(v4(13803)),
            "the proven address must be held as-is, not just walked"
        );
        assert_eq!(m.seeds[0], 13803, "and it is the best walk centre too");
        assert!(m.seeds.contains(&28615), "the advert stays a candidate");
    }

    #[test]
    fn seek_skips_reserved_ports_near_the_floor() {
        let mut m = model(1026);
        let ports = m.next_seek_ports(SEEK_PER_ROUND);
        assert!(ports.iter().all(|&p| p >= 1024), "got {ports:?}");
    }

    #[test]
    fn opening_window_is_hold_only_then_both_halves() {
        let now = Instant::now();
        let mut m = model(5000);
        assert_eq!(m.phase(now), Phase::HoldOnly, "cone pairs pay nothing extra");
        m.created = now - HOLD_ONLY - Duration::from_millis(1);
        m.campaign_start = now;
        assert_eq!(m.phase(now), Phase::HoldAndSeek);
        // Past the opening window the walk NEVER stops; cooling only slows the
        // pace. Stopping it cost two thirds of the search rate for nothing.
        m.campaign_start = now - CAMPAIGN - Duration::from_secs(1);
        assert_eq!(m.phase(now), Phase::HoldAndSeek, "a cooled peer still searches");
        assert_eq!(m.gap(now), COOL_HOLD_GAP, "it just searches more slowly");
        m.campaign_start = now - CAMPAIGN_EVERY - HOLD_ONLY - Duration::from_secs(1);
        assert_eq!(m.phase(now), Phase::HoldAndSeek, "campaigns must never stop");
        assert_eq!(m.gap(now), ROUND_GAP);
    }

    /// The fair-share split: a lone peer keeps the full budget, a crowded room
    /// shrinks each round proportionally, and the floor stops a huge room from
    /// fragmenting rounds into uselessness.
    #[test]
    fn seek_budget_is_shared_fairly_across_searching_peers() {
        assert_eq!(seek_budget(1), SEEK_PER_ROUND);
        assert_eq!(seek_budget(2), SEEK_PER_ROUND / 2);
        assert_eq!(seek_budget(16), MIN_SEEK_PER_ROUND, "the floor holds");
        assert!(seek_budget(0) >= MIN_SEEK_PER_ROUND);
        // The floor must leave room for the outward walk beyond the near-field
        // ring, or a crowded room freezes every walk at the ring.
        let ring_cost = 2 * NEAR_RADIUS as usize * 2 + SEED_CAP;
        assert!(
            MIN_SEEK_PER_ROUND > ring_cost,
            "floor {MIN_SEEK_PER_ROUND} must exceed the near-field ring's {ring_cost}"
        );
    }

    /// Campaign phases must be spread over the cycle: two peers created in the
    /// same instant should not share one hot window (they would contend for the
    /// shared pacer and then idle together).
    #[test]
    fn campaign_phases_are_staggered_across_peers() {
        let a = phase_offset(PunchKey::of_id(1));
        let b = phase_offset(PunchKey::of_id(2));
        assert_ne!(a, b, "distinct peers need distinct hot-window phases");
        assert!(a < CAMPAIGN_EVERY && b < CAMPAIGN_EVERY);
        // Determinism: the same key always lands on the same phase.
        assert_eq!(a, phase_offset(PunchKey::of_id(1)));
    }

    /// Evidence adopted before the model existed becomes the search centre
    /// without pretending the peer was just heard from (see `seed_confirmed`).
    #[test]
    fn seed_confirmed_aims_the_walk_without_marking_reached() {
        let mut m = model(5000);
        m.seed_confirmed(v4(6200));
        assert_eq!(m.confirmed, Some(v4(6200)));
        assert_eq!(m.anchor, Some(6200));
        assert!(m.reached_at.is_none(), "stale evidence must not count as fresh traffic");
        assert_eq!(m.seeds[0], 6200);
    }

    #[test]
    fn rounds_are_rate_limited_and_rearm_on_endpoint_change() {
        let now = Instant::now();
        let mut m = model(5000);
        assert!(m.is_due(now), "a fresh peer punches immediately");
        m.last_round = Some(now);
        assert!(!m.is_due(now), "a second round in the same tick is dropped");
        assert!(m.is_due(now + ROUND_GAP));
        let started = now - CAMPAIGN;
        m.campaign_start = started;
        m.rearm(vec![v4(6000)], Instant::now());
        assert_eq!(m.campaign_start, started, "a new endpoint must not reset the clock");
        assert_eq!(m.seeds[0], 6000, "but it is the freshest candidate");
        assert!(m.seeds.contains(&5000), "the old port stays a candidate");
    }

    /// A re-advertised endpoint punches through the round gap: the engine's
    /// is_punch_due promises an immediate round on fresh evidence, so the
    /// gap gate inside `punch` must not swallow the round it asked for. The
    /// normal schedule keeps gating everything else.
    #[test]
    fn a_readvertised_endpoint_punches_through_the_round_gap() {
        let now = Instant::now();
        let mut m = model(5000);
        m.last_round = Some(now); // a round just fired
        assert!(!m.round_due(now, false), "without fresh evidence the gap holds");
        assert!(m.round_due(now, true), "a re-advert punches through the gap");
        assert!(
            m.round_due(now + ROUND_GAP, false),
            "and the normal schedule resumes after the gap"
        );
    }

    /// Wall-clock seconds for the walk to cover `real_port`, replaying the real
    /// schedule round by round (so it measures the shipped behaviour, including
    /// the hot/cool pace change, rather than restating a constant).
    fn seconds_to_reach(adv: u16, real_port: u16) -> (u64, usize) {
        let mut m = model(adv);
        let start = Instant::now();
        // 2 primaries + the fan-out tier hold the exact endpoints; the walk is
        // the only part that grows with SEEK_PER_ROUND.
        let per_round = 2 + 64 + SEEK_PER_ROUND;
        let mut at = start;
        for _ in 0..20_000u32 {
            if m.next_seek_ports(SEEK_PER_ROUND).contains(&real_port) {
                return (at.saturating_duration_since(start).as_secs(), per_round);
            }
            // `phase` is HoldAndSeek throughout, so only the gap varies.
            m.campaign_start = start;
            at += m.gap(at);
        }
        (u64::MAX, per_round)
    }

    /// Every offset here was measured on the two real CGNATs in the logs: the
    /// peer advertised one port and answered on another, +59 / +202 / +470 /
    /// +533 / +1918 / +3219 away. The budget is the user's: two minutes.
    #[test]
    fn walk_covers_measured_offsets_inside_the_two_minute_budget() {
        const BUDGET: u64 = 140;
        for (adv, real, label) in [
            (54384u16, 54443u16, "+59"),
            (55200, 55402, "+202"),
            (56789, 57259, "+470"),
            (56246, 56779, "+533"),
            (56110, 58028, "+1918"),
            (51950, 55169, "+3219"),
            (55331, 55041, "-290"),
        ] {
            let (secs, cost) = seconds_to_reach(adv, real);
            assert!(
                secs <= BUDGET,
                "offset {label} needs {secs}s, over the {BUDGET}s budget"
            );
            assert!(cost <= 256, "per-round packet budget regressed to {cost}");
        }
    }

    #[test]
    fn pacer_bounds_the_rate_and_never_banks_a_burst() {
        let p = Pacer::new();
        assert!(p.reserve(PACE_PPS as usize).is_zero(), "first claim runs now");
        // A second claim of the same size must wait roughly a full second.
        let wait = p.reserve(PACE_PPS as usize);
        assert!(
            wait >= Duration::from_millis(900) && wait <= Duration::from_millis(1100),
            "expected ~1s of backpressure, got {wait:?}"
        );
    }
}
