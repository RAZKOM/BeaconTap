//! The engine owns all mutable session state. It takes [`RawEvent`]s (through a reorder
//! buffer) and [`Command`]s, and builds immutable [`Snapshot`]s for the UI.
//!
//! Attribution rules for network events:
//! - PID known and tracked: counted into a flow owned by that process incarnation.
//! - PID known and not tracked: ignored (that is most of the machine's traffic).
//! - PID unknown: parked for [`PARK_WINDOW_NS`], retried when a Start event for that PID
//!   arrives, otherwise counted as unattributed. ETW delivers events per CPU buffer, so a
//!   child's first packet can be handed to us before its Start.
//! - PID exited less than [`EXIT_GRACE_NS`] ago: counted into that incarnation. The kernel
//!   logs a socket's last receive and its Disconnect after the process's End event.

use super::packets::{FlowDir, PacketStore, StoredPacket};
use super::sequencer::Sequencer;
use super::timeline::Timeline;
use super::wire::{self, TlsError};
use super::*;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

/// How far out of order events may arrive before they are considered unattributable.
pub const REORDER_WINDOW: Duration = Duration::from_secs(1);
/// A Start event for an already live PID merges into it when the two starts are this close.
const MERGE_SLACK_NS: i64 = 2_000_000_000;
/// How long a network event for an unknown PID waits for that PID's Start event.
pub const PARK_WINDOW_NS: i64 = 2_000_000_000;
const PARK_MAX: usize = 20_000;
/// Network events for a PID that exited this recently still belong to that incarnation.
pub const EXIT_GRACE_NS: i64 = 5_000_000_000;
const RECENT_EXIT_PRUNE_AT: usize = 256;
/// How long a frame waits for a flow with its addresses to appear. Socket events pass through
/// the 1 s reorder buffer, so a connection's first packets always arrive before its flow.
pub const PACKET_PARK_NS: i64 = 3_000_000_000;
const PACKET_PARK_MAX: usize = 20_000;
const PACKET_PARK_MAX_BYTES: usize = 16 * 1024 * 1024;
/// Frames of a connection some other program owns are dropped on sight for this long after its
/// last socket event. Without that, one unrelated download fills the parking lot and pushes out
/// the handshakes of the connections we do want.
const FOREIGN_TTL_NS: i64 = 10_000_000_000;
const FOREIGN_MAX: usize = 50_000;
/// A ClientHello larger than this is not one.
const HELLO_MAX: usize = 16 * 1024;

/// Flow addresses without a notion of local and remote, for matching parked frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct PairKey {
    proto: Proto,
    a: SocketAddr,
    b: SocketAddr,
}

fn pair_key(proto: Proto, x: SocketAddr, y: SocketAddr) -> PairKey {
    if (x.ip(), x.port()) <= (y.ip(), y.port()) {
        PairKey { proto, a: x, b: y }
    } else {
        PairKey { proto, a: y, b: x }
    }
}

/// The hint a ClientHello gives. `wrap` is the kind for a name said in the clear.
fn hello_hint(hello: wire::ClientHello, wrap: fn(Arc<str>) -> NameHint) -> NameHint {
    let hidden = hello.hides_name();
    match hello.sni.map(Arc::from) {
        sni if hidden => NameHint::Ech(sni),
        Some(name) => wrap(name),
        None => NameHint::None,
    }
}

/// Reassembly of the client's first bytes on a TCP flow, until a ClientHello is parsed or the
/// bytes turn out not to be TLS.
enum HelloState {
    Pending { base_seq: u32, buf: Vec<u8> },
    Done,
}

/// Reassembly of the CRYPTO stream in a UDP flow's client Initial packets, until a
/// ClientHello is parsed or the datagrams turn out not to be QUIC.
#[cfg(feature = "quic-sni")]
enum QuicState {
    Pending {
        /// Contiguous handshake bytes from offset 0.
        buf: Vec<u8>,
        /// Frames that arrived ahead of a gap.
        ahead: Vec<(u64, Vec<u8>)>,
        datagrams: u8,
    },
    Done,
}
/// Client Initial datagrams looked at per flow before giving up. A big ClientHello (post-quantum
/// key share) takes two or three; retransmits add a few.
#[cfg(feature = "quic-sni")]
const QUIC_DATAGRAMS_MAX: u8 = 12;
const MAX_FLOWS: usize = 250_000;
const MAX_DNS_IPS: usize = 100_000;
const DNS_HINTS_PER_IP: usize = 6;

struct DnsHint {
    name: Arc<str>,
    pid: u32,
    key: Option<ProcessKey>,
    ts: Timestamp,
}

pub struct Engine {
    seq: Sequencer<RawEvent>,
    procs: HashMap<ProcessKey, ProcessNode>,
    live_by_pid: HashMap<u32, ProcessKey>,
    /// Incarnations that exited recently, by PID: (key, exit time). Their late events count.
    recent_exit: HashMap<u32, (ProcessKey, Timestamp)>,
    roots: Vec<ProcessKey>,
    /// PIDs registered by the launcher whose Start event is still expected.
    expected: HashSet<u32>,
    flows: Vec<Flow>,
    /// Latest flow for each owner and key. Older incarnations stay in `flows`. The owner is
    /// part of the index because two processes can hold the same addresses at once: both ends
    /// of a loopback connection, or two programs sharing a multicast port.
    flow_index: HashMap<(ProcessKey, FlowKey), FlowId>,
    /// Latest flow for each key whoever owns it, for frames, which carry no PID.
    flow_by_addr: HashMap<FlowKey, FlowId>,
    flows_by_remote: HashMap<IpAddr, Vec<FlowId>>,
    flows_by_owner: HashMap<ProcessKey, Vec<FlowId>>,
    dns: HashMap<IpAddr, Vec<DnsHint>>,
    /// Network events waiting for their PID's Start event: (deadline, event).
    parked: HashMap<u32, Vec<(Timestamp, RawEvent)>>,
    parked_count: usize,
    /// Newest event timestamp applied so far; the clock parking expiry runs on.
    latest_ts: Timestamp,
    loopback: Totals,
    timeline: Timeline,
    store: PacketStore,
    /// Frames whose flow is not known yet, by address pair, each with its serial.
    packet_park: HashMap<PairKey, VecDeque<(u64, RawPacket)>>,
    /// Parking order: (deadline, pair, serial). Expiry walks it from the front.
    packet_park_order: VecDeque<(Timestamp, PairKey, u64)>,
    packet_park_count: usize,
    packet_park_bytes: usize,
    packet_serial: u64,
    /// Address pairs owned by untracked processes, with the time of their last socket event.
    foreign: HashMap<PairKey, Timestamp>,
    hello: HashMap<FlowId, HelloState>,
    #[cfg(feature = "quic-sni")]
    quic: HashMap<FlowId, QuicState>,
    stats: EngineStats,
    generation: u64,
    capture: CaptureState,
    target: Option<String>,
    /// Adopt new processes by image name as well as by parent.
    follow_same_name: bool,
    dirty: bool,
}

impl Default for Engine {
    fn default() -> Self {
        Self::new()
    }
}

impl Engine {
    pub fn new() -> Self {
        Engine {
            seq: Sequencer::new(REORDER_WINDOW),
            procs: HashMap::new(),
            live_by_pid: HashMap::new(),
            recent_exit: HashMap::new(),
            roots: Vec::new(),
            expected: HashSet::new(),
            flows: Vec::new(),
            flow_index: HashMap::new(),
            flow_by_addr: HashMap::new(),
            flows_by_remote: HashMap::new(),
            flows_by_owner: HashMap::new(),
            dns: HashMap::new(),
            parked: HashMap::new(),
            parked_count: 0,
            latest_ts: 0,
            loopback: Totals::default(),
            timeline: Timeline::default(),
            store: PacketStore::new(PacketStore::DEFAULT_CAP),
            packet_park: HashMap::new(),
            packet_park_order: VecDeque::new(),
            packet_park_count: 0,
            packet_park_bytes: 0,
            packet_serial: 0,
            foreign: HashMap::new(),
            hello: HashMap::new(),
            #[cfg(feature = "quic-sni")]
            quic: HashMap::new(),
            stats: EngineStats::default(),
            generation: 0,
            capture: CaptureState::Idle,
            target: None,
            follow_same_name: false,
            dirty: true,
        }
    }

    pub fn handle(&mut self, input: EngineInput) {
        match input {
            EngineInput::Event(ev) => self.push_event(ev),
            EngineInput::Command(cmd) => self.command(cmd),
            EngineInput::Request(Request::Packets(reply)) => {
                // Never block the engine on a slow reader; a full channel means the UI gave up.
                let _ = reply.try_send(self.packet_dump());
            }
        }
    }

    /// Copy of the packet store with each flow's owner and name, for pcapng export. In capture
    /// order: the store itself has parked frames after ones that were captured later.
    pub fn packet_dump(&self) -> PacketDump {
        let mut packets: Vec<StoredPacket> = self.store.iter().cloned().collect();
        packets.sort_by_key(|p| p.ts);
        let mut flows: HashMap<FlowId, FlowAnnot> = HashMap::new();
        for p in &packets {
            if flows.contains_key(&p.flow) {
                continue;
            }
            let Some(f) = self.flows.get(p.flow as usize) else {
                continue;
            };
            let process = self
                .procs
                .get(&f.owner)
                .map(|n| n.name.clone())
                .unwrap_or_default();
            flows.insert(
                p.flow,
                FlowAnnot {
                    pid: f.owner.pid,
                    process,
                    key: f.key,
                    name: f.name.name().map(str::to_string),
                    name_source: f.name.source_label(),
                },
            );
        }
        PacketDump {
            packets,
            flows,
            evicted: self.store.evicted,
            cap_bytes: self.store.cap_bytes(),
        }
    }

    /// Queue an event in the reorder buffer. Nothing is applied until [`Engine::release`].
    pub fn push_event(&mut self, ev: RawEvent) {
        self.stats.events_seen += 1;
        self.seq.push(ev.ts(), ev);
    }

    /// Apply every event the reorder buffer is willing to release, then expire parked events
    /// whose deadline the event clock has passed. Returns how many events were applied.
    pub fn release(&mut self, force: bool) -> usize {
        let batch = self.seq.release(force);
        let n = batch.len();
        for ev in batch {
            self.apply(ev);
        }
        self.stats.reordered = self.seq.reordered();
        self.expire_parked(self.latest_ts);
        n
    }

    pub fn pending(&self) -> usize {
        self.seq.len()
    }

    pub fn command(&mut self, cmd: Command) {
        match cmd {
            Command::Attach {
                root_pid,
                processes,
                connections,
            } => self.attach(root_pid, &processes, &connections),
            Command::Resync {
                processes,
                connections,
            } => self.resync(&processes, connections.as_deref()),
            Command::Launch {
                pid,
                create_time,
                name,
                image_path,
                cmdline,
            } => self.launch(pid, create_time, name, image_path, cmdline),
            Command::CaptureState(s) => {
                self.capture = s;
                self.dirty = true;
            }
            Command::FollowSameName(on) => self.follow_same_name = on,
            Command::Reset => self.reset(),
        }
    }

    /// Forget the target, its tree and its flows. The DNS cache is machine-wide knowledge and
    /// survives, so a new target's first flows can still be named.
    fn reset(&mut self) {
        self.procs.clear();
        self.live_by_pid.clear();
        self.recent_exit.clear();
        self.roots.clear();
        self.expected.clear();
        self.flows.clear();
        self.flow_index.clear();
        self.flow_by_addr.clear();
        self.flows_by_remote.clear();
        self.flows_by_owner.clear();
        self.parked.clear();
        self.parked_count = 0;
        self.loopback = Totals::default();
        self.timeline.clear();
        self.store.clear();
        self.packet_park.clear();
        self.packet_park_order.clear();
        self.packet_park_count = 0;
        self.packet_park_bytes = 0;
        self.foreign.clear();
        self.hello.clear();
        #[cfg(feature = "quic-sni")]
        self.quic.clear();
        self.target = None;
        self.stats = EngineStats::default();
        self.dirty = true;
    }

    /// Apply one event immediately, bypassing the reorder buffer. Public so tests and replays
    /// can feed recorded streams in a known order.
    pub fn apply(&mut self, ev: RawEvent) {
        self.stats.events_applied += 1;
        self.latest_ts = self.latest_ts.max(ev.ts());
        match ev {
            RawEvent::ProcessStart {
                ts,
                pid,
                parent_pid,
                image,
                cmdline,
                create_time,
                session_id,
                elevated,
                rundown,
                source: _,
            } => {
                self.on_start(
                    ts,
                    pid,
                    parent_pid,
                    image,
                    cmdline,
                    create_time,
                    session_id,
                    elevated,
                    rundown,
                );
                self.retry_parked(pid);
            }
            RawEvent::ProcessEnd {
                ts,
                pid,
                exit_code,
                create_time: _,
            } => self.on_end(ts, pid, exit_code),
            RawEvent::Net {
                ts,
                pid,
                proto,
                op,
                src,
                dst,
                size,
            } => self.on_net(ts, pid, proto, op, src, dst, size, false),
            RawEvent::Dns {
                ts,
                pid,
                name,
                addrs,
                source: _,
            } => self.on_dns(ts, pid, &name, &addrs),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn on_start(
        &mut self,
        ts: Timestamp,
        pid: u32,
        parent_pid: u32,
        image: String,
        cmdline: Option<String>,
        create_time: Option<Timestamp>,
        session_id: Option<u32>,
        elevated: Option<bool>,
        rundown: bool,
    ) {
        let start = create_time.unwrap_or(ts);
        if let Some(existing) = self.live_by_pid.get(&pid).copied() {
            let same =
                self.expected.contains(&pid) || (existing.start - start).abs() < MERGE_SLACK_NS;
            if same {
                self.expected.remove(&pid);
                let parent = self.resolve_parent(parent_pid, existing.start);
                if let Some(node) = self.procs.get_mut(&existing) {
                    if node.name.is_empty() {
                        node.name = image_basename(&image).to_string();
                    }
                    if node.image_path.is_none() && image.contains('\\') {
                        node.image_path = Some(image);
                    }
                    if node.cmdline.is_none() {
                        node.cmdline = cmdline.filter(|c| !c.is_empty());
                    }
                    if node.session_id.is_none() {
                        node.session_id = session_id;
                    }
                    if node.elevated.is_none() {
                        node.elevated = elevated;
                    }
                    if node.parent.is_none() && !node.root {
                        node.parent = parent;
                    }
                }
                self.dirty = true;
                return;
            }
            // The PID was reused and we missed the End. Close the old incarnation.
            log::debug!("pid {pid} reused without an End event; closing old node");
            self.close(existing, ts, None);
        }

        let mut parent = self.resolve_parent(parent_pid, start);
        let mut tracked = parent
            .and_then(|p| self.procs.get(&p))
            .map(|p| p.tracked)
            .unwrap_or(false);
        let name = image_basename(&image).to_string();
        // Started by something outside the tree but named like something inside it: adopt it
        // as an extra root when asked to. The real parent is dropped so the pane shows it
        // where it belongs.
        let adopted = !tracked && self.follow_same_name && self.tracked_by_name(&name);
        if adopted {
            tracked = true;
            parent = None;
        }
        let key = ProcessKey { pid, start };
        let node = ProcessNode {
            key,
            parent,
            name,
            image_path: if image.contains('\\') {
                Some(image)
            } else {
                None
            },
            cmdline: cmdline.filter(|c| !c.is_empty()),
            session_id,
            elevated,
            started: start,
            exited: None,
            exit_code: None,
            tracked,
            root: adopted,
            totals: Totals::default(),
            subtree: Totals::default(),
            children: Vec::new(),
        };
        let _ = rundown;
        self.procs.insert(key, node);
        self.live_by_pid.insert(pid, key);
        self.recent_exit.remove(&pid);
        if adopted {
            self.roots.push(key);
            self.stats.processes_adopted += 1;
            log::info!("pid {pid} ({}) adopted by name", self.procs[&key].name);
        }
        if tracked {
            self.dirty = true;
        }
    }

    /// Is some tracked process, live or exited, called `name`?
    fn tracked_by_name(&self, name: &str) -> bool {
        !name.is_empty()
            && self
                .procs
                .values()
                .any(|n| n.tracked && n.name.eq_ignore_ascii_case(name))
    }

    fn on_end(&mut self, ts: Timestamp, pid: u32, exit_code: Option<u32>) {
        self.expected.remove(&pid);
        match self.live_by_pid.get(&pid).copied() {
            Some(key) => self.close(key, ts, exit_code),
            None => log::trace!("End for unknown pid {pid}"),
        }
    }

    fn close(&mut self, key: ProcessKey, ts: Timestamp, exit_code: Option<u32>) {
        let tracked = self.is_tracked(key);
        if tracked {
            if let Some(node) = self.procs.get_mut(&key) {
                node.exited = Some(ts);
                node.exit_code = exit_code;
            }
            self.dirty = true;
        } else {
            // Nothing shows it and nothing can descend from it any more. Its late events are
            // still recognised as untracked through `recent_exit`.
            self.procs.remove(&key);
        }
        if self.live_by_pid.get(&key.pid) == Some(&key) {
            self.live_by_pid.remove(&key.pid);
        }
        self.recent_exit.insert(key.pid, (key, ts));
        // The kernel closes the process's sockets with it. A Disconnect may still follow; it
        // is attributed through `recent_exit` and finds the flow already closed.
        if let Some(ids) = self.flows_by_owner.get(&key) {
            for &id in ids {
                let f = &mut self.flows[id as usize];
                if f.state != FlowState::Closed {
                    f.state = FlowState::Closed;
                    f.last_seen = f.last_seen.max(ts);
                    self.dirty = true;
                }
            }
        }
    }

    /// The live process holding `parent_pid`, provided it started no later than the child.
    fn resolve_parent(&self, parent_pid: u32, child_start: Timestamp) -> Option<ProcessKey> {
        let key = *self.live_by_pid.get(&parent_pid)?;
        // A parent that "started" after its child is a reused PID; the real parent is gone.
        if key.start > child_start + MERGE_SLACK_NS {
            return None;
        }
        Some(key)
    }

    fn is_tracked(&self, key: ProcessKey) -> bool {
        self.procs.get(&key).map(|n| n.tracked).unwrap_or(false)
    }

    // ---- network -------------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    fn on_net(
        &mut self,
        ts: Timestamp,
        pid: u32,
        proto: Proto,
        op: NetOp,
        src: SocketAddr,
        dst: SocketAddr,
        size: u32,
        retry: bool,
    ) {
        let owner = self.live_by_pid.get(&pid).copied().or_else(|| {
            self.recent_exit
                .get(&pid)
                .filter(|(_, exit_ts)| ts <= exit_ts + EXIT_GRACE_NS)
                .map(|(k, _)| *k)
        });
        let Some(owner) = owner else {
            if retry || pid == 0 {
                self.stats.unattributed += 1;
            } else {
                self.park(
                    pid,
                    ts,
                    RawEvent::Net {
                        ts,
                        pid,
                        proto,
                        op,
                        src,
                        dst,
                        size,
                    },
                );
            }
            return;
        };
        if !self.is_tracked(owner) {
            self.stats.ignored_untracked += 1;
            if self.stats.packets_seen > 0 {
                let pair = pair_key(proto, normalize_addr(src), normalize_addr(dst));
                self.note_foreign(pair, ts, op);
            }
            return;
        }
        let (local, remote) = if op.local_is_src() {
            (src, dst)
        } else {
            (dst, src)
        };
        let key = FlowKey {
            proto,
            local: normalize_addr(local),
            remote: normalize_addr(remote),
        };
        let id = match self.find_flow(owner, key, op) {
            Some(id) => id,
            None => {
                if op == NetOp::Disconnect {
                    // Closing a connection we never saw open. Nothing to show.
                    return;
                }
                match self.create_flow(key, owner, ts, op) {
                    Some(id) => id,
                    None => return,
                }
            }
        };
        let flow = &mut self.flows[id as usize];
        flow.last_seen = flow.last_seen.max(ts);
        let loopback = flow.loopback;
        let owner = flow.owner;
        match op {
            NetOp::Send => {
                flow.up.bytes += u64::from(size);
                flow.up.events += 1;
            }
            NetOp::Recv => {
                flow.down.bytes += u64::from(size);
                flow.down.events += 1;
            }
            // Seen being opened after all: the connection table was read just after it.
            NetOp::Connect => flow.pre_existing = false,
            NetOp::Accept => {
                flow.inbound = true;
                flow.pre_existing = false;
            }
            NetOp::Disconnect => flow.state = FlowState::Closed,
        }
        if size > 0 {
            let (up, down) = match op {
                NetOp::Send => (u64::from(size), 0),
                NetOp::Recv => (0, u64::from(size)),
                _ => (0, 0),
            };
            if loopback {
                self.loopback.bytes_up += up;
                self.loopback.bytes_down += down;
            } else {
                if let Some(node) = self.procs.get_mut(&owner) {
                    node.totals.bytes_up += up;
                    node.totals.bytes_down += down;
                }
                self.timeline.add(owner, ts, up, down);
            }
        }
        self.dirty = true;
    }

    // ---- packets -------------------------------------------------------------------------

    /// A frame from the packet layer. Matched to a flow by addresses, either way round;
    /// otherwise parked until its flow appears or the window passes.
    pub fn handle_packet(&mut self, p: RawPacket) {
        self.stats.packets_seen += 1;
        let m = p.meta;
        let key = FlowKey {
            proto: m.proto,
            local: m.src,
            remote: m.dst,
        };
        if let Some(&id) = self.flow_by_addr.get(&key) {
            self.apply_packet(id, p);
            return;
        }
        if let Some(&id) = self.flow_by_addr.get(&key.swapped()) {
            self.apply_packet(id, p);
            return;
        }
        // Someone else's DNS answer is still a machine-wide hint.
        if m.proto == Proto::Udp && m.src.port() == 53 {
            if let Some((name, addrs)) = wire::dns_response(p.payload()) {
                self.stats.wire_dns += 1;
                self.on_dns(p.ts, 0, &name, &addrs);
            }
        }
        let pair = pair_key(m.proto, m.src, m.dst);
        if m.tcp_syn {
            // A new connection on addresses some other program used before. May be ours.
            self.foreign.remove(&pair);
        } else if self
            .foreign
            .get(&pair)
            .is_some_and(|seen| p.ts - seen < FOREIGN_TTL_NS)
        {
            self.stats.packets_foreign += 1;
            return;
        }
        self.park_packet(p);
    }

    /// Remember that `pair` belongs to a process outside the tree and drop its parked frames.
    fn note_foreign(&mut self, pair: PairKey, ts: Timestamp, op: NetOp) {
        if op == NetOp::Disconnect {
            self.foreign.remove(&pair);
            return;
        }
        if self.foreign.len() >= FOREIGN_MAX && !self.foreign.contains_key(&pair) {
            self.foreign.retain(|_, seen| ts - *seen < FOREIGN_TTL_NS);
            if self.foreign.len() >= FOREIGN_MAX {
                return;
            }
        }
        if self.foreign.insert(pair, ts).is_none() {
            // Their entries in `packet_park_order` are skipped when they come up.
            for (_, p) in self.packet_park.remove(&pair).unwrap_or_default() {
                self.packet_park_bytes -= p.frame.len();
                self.packet_park_count -= 1;
                self.stats.packets_foreign += 1;
            }
            self.stats.packets_parked = self.packet_park_count;
        }
    }

    fn apply_packet(&mut self, id: FlowId, p: RawPacket) {
        let m = p.meta;
        let (dir, owner, proto, name_rank) = {
            let f = &mut self.flows[id as usize];
            let dir = if m.src == f.key.local {
                FlowDir::Up
            } else {
                FlowDir::Down
            };
            let c = match dir {
                FlowDir::Up => &mut f.up,
                FlowDir::Down => &mut f.down,
            };
            c.wire += p.frame.len() as u64;
            c.packets += 1;
            f.last_seen = f.last_seen.max(p.ts);
            (dir, f.owner, f.key.proto, f.name.rank())
        };
        self.stats.packets_matched += 1;
        if proto == Proto::Tcp && dir == FlowDir::Up && m.payload_len > 0 && name_rank < RANK_SNI {
            self.feed_hello(id, m.tcp_seq.unwrap_or(0), p.payload());
        }
        #[cfg(feature = "quic-sni")]
        if proto == Proto::Udp
            && dir == FlowDir::Up
            && name_rank < RANK_SNI
            && p.payload().first().is_some_and(|b| b & 0xc0 == 0xc0)
        {
            self.feed_quic(id, p.payload());
        }
        if proto == Proto::Udp && m.src.port() == 53 && m.payload_len > 0 {
            if let Some((name, addrs)) = wire::dns_response(p.payload()) {
                self.stats.wire_dns += 1;
                self.on_dns(p.ts, owner.pid, &name, &addrs);
            }
        }
        self.store.push(StoredPacket {
            ts: p.ts,
            if_index: p.if_index,
            flow: id,
            dir,
            truncated: p.truncated,
            frame: p.frame,
        });
        self.dirty = true;
    }

    fn feed_hello(&mut self, id: FlowId, seq: u32, payload: &[u8]) {
        let state = self.hello.entry(id).or_insert(HelloState::Pending {
            base_seq: seq,
            buf: Vec::new(),
        });
        let HelloState::Pending { base_seq, buf } = state else {
            return;
        };
        if buf.is_empty() {
            if payload.len() < 2 || payload[0] != 0x16 || payload[1] != 0x03 {
                *state = HelloState::Done;
                return;
            }
            *base_seq = seq;
        }
        let off = seq.wrapping_sub(*base_seq) as usize;
        if off > buf.len() {
            // A segment is missing in between; waiting for retransmits is not worth it.
            *state = HelloState::Done;
            return;
        }
        if off + payload.len() <= buf.len() {
            return; // retransmit of what we have
        }
        buf.extend_from_slice(&payload[buf.len() - off..]);
        if buf.len() > HELLO_MAX {
            *state = HelloState::Done;
            return;
        }
        let hello = match wire::client_hello(buf) {
            Ok(h) => h,
            Err(TlsError::Incomplete) => return,
            Err(TlsError::NotTls) => {
                *state = HelloState::Done;
                return;
            }
        };
        *state = HelloState::Done;
        let hint = hello_hint(hello, NameHint::Sni);
        let f = &mut self.flows[id as usize];
        if hint.rank() > f.name.rank() {
            f.name = hint;
            self.stats.sni_names += 1;
            self.dirty = true;
        }
    }

    #[cfg(feature = "quic-sni")]
    fn feed_quic(&mut self, id: FlowId, datagram: &[u8]) {
        use crate::model::quic::{self, QuicError};
        let state = self.quic.entry(id).or_insert(QuicState::Pending {
            buf: Vec::new(),
            ahead: Vec::new(),
            datagrams: 0,
        });
        let QuicState::Pending {
            buf,
            ahead,
            datagrams,
        } = state
        else {
            return;
        };
        let frames = match quic::client_initial_crypto(datagram) {
            Ok(f) => f,
            // Not QUIC, or the client has moved past its Initial packets: nothing more to read.
            Err(QuicError::NotInitial) => {
                *state = QuicState::Done;
                return;
            }
            Err(_) => {
                *datagrams += 1;
                if *datagrams >= QUIC_DATAGRAMS_MAX {
                    *state = QuicState::Done;
                }
                return;
            }
        };
        *datagrams += 1;
        for (off, data) in frames {
            if off as usize > HELLO_MAX || data.len() > HELLO_MAX {
                *state = QuicState::Done;
                return;
            }
            ahead.push((off, data));
        }
        // Pull everything contiguous into the buffer; keep only what is still ahead of it.
        loop {
            let have = buf.len() as u64;
            let Some(i) = ahead
                .iter()
                .position(|(off, d)| *off <= have && *off + d.len() as u64 > have)
            else {
                break;
            };
            let (off, d) = ahead.swap_remove(i);
            buf.extend_from_slice(&d[(have - off) as usize..]);
        }
        let have = buf.len() as u64;
        ahead.retain(|(off, d)| *off + d.len() as u64 > have);
        if buf.len() > HELLO_MAX || ahead.iter().map(|(_, d)| d.len()).sum::<usize>() > HELLO_MAX {
            *state = QuicState::Done;
            return;
        }
        let hello = match wire::client_hello_handshake(buf) {
            Ok(h) => h,
            Err(TlsError::Incomplete) => {
                if *datagrams >= QUIC_DATAGRAMS_MAX {
                    *state = QuicState::Done;
                }
                return;
            }
            Err(TlsError::NotTls) => {
                *state = QuicState::Done;
                return;
            }
        };
        *state = QuicState::Done;
        let hint = hello_hint(hello, NameHint::Quic);
        let f = &mut self.flows[id as usize];
        if hint.rank() > f.name.rank() {
            f.name = hint;
            self.stats.quic_names += 1;
            self.dirty = true;
        }
    }

    fn park_packet(&mut self, p: RawPacket) {
        while self.packet_park_count >= PACKET_PARK_MAX
            || self.packet_park_bytes + p.frame.len() > PACKET_PARK_MAX_BYTES
        {
            if !self.expire_front_packet(None) {
                break;
            }
        }
        let m = p.meta;
        let pair = pair_key(m.proto, m.src, m.dst);
        self.packet_serial += 1;
        let serial = self.packet_serial;
        self.packet_park_bytes += p.frame.len();
        self.packet_park_count += 1;
        self.packet_park_order
            .push_back((p.ts + PACKET_PARK_NS, pair, serial));
        self.packet_park
            .entry(pair)
            .or_default()
            .push_back((serial, p));
        self.stats.packets_parked = self.packet_park_count;
    }

    /// Drop the oldest parked frame if its deadline is at or before `clock` (any deadline when
    /// `clock` is `None`). Returns whether something was dropped or skipped.
    fn expire_front_packet(&mut self, clock: Option<Timestamp>) -> bool {
        let Some(&(deadline, pair, serial)) = self.packet_park_order.front() else {
            return false;
        };
        if let Some(c) = clock {
            if deadline > c {
                return false;
            }
        }
        self.packet_park_order.pop_front();
        let mut emptied = false;
        if let Some(list) = self.packet_park.get_mut(&pair) {
            if list.front().map(|(s, _)| *s) == Some(serial) {
                if let Some((_, p)) = list.pop_front() {
                    self.packet_park_bytes -= p.frame.len();
                    self.packet_park_count -= 1;
                    self.stats.packets_expired += 1;
                    self.stats.packets_parked = self.packet_park_count;
                }
            }
            emptied = list.is_empty();
        }
        if emptied {
            self.packet_park.remove(&pair);
        }
        true
    }

    fn replay_parked_packets(&mut self, id: FlowId, key: FlowKey) {
        let pair = pair_key(key.proto, key.local, key.remote);
        let Some(list) = self.packet_park.remove(&pair) else {
            return;
        };
        for (_, p) in list {
            self.packet_park_bytes -= p.frame.len();
            self.packet_park_count -= 1;
            self.apply_packet(id, p);
        }
        self.stats.packets_parked = self.packet_park_count;
    }

    /// The packet store, for export.
    pub fn packet_store(&self) -> &PacketStore {
        &self.store
    }

    /// The owner's flow this event belongs to. Tries the key as computed, then with local and
    /// remote swapped (counted, so a wrong direction assumption shows up in the status bar).
    /// When both ends are this machine the swapped key is simply the other end, so it is not
    /// tried.
    fn find_flow(&mut self, owner: ProcessKey, key: FlowKey, op: NetOp) -> Option<FlowId> {
        let reusable = |f: &Flow| {
            !(f.state == FlowState::Closed && matches!(op, NetOp::Connect | NetOp::Accept))
        };
        if let Some(&id) = self.flow_index.get(&(owner, key)) {
            if reusable(&self.flows[id as usize]) {
                return Some(id);
            }
            return None;
        }
        if is_loopback(key.remote.ip()) || key.local.ip() == key.remote.ip() {
            return None;
        }
        if let Some(&id) = self.flow_index.get(&(owner, key.swapped())) {
            if reusable(&self.flows[id as usize]) {
                self.stats.direction_swapped += 1;
                return Some(id);
            }
        }
        None
    }

    fn create_flow(
        &mut self,
        key: FlowKey,
        owner: ProcessKey,
        ts: Timestamp,
        op: NetOp,
    ) -> Option<FlowId> {
        if self.flows.len() >= MAX_FLOWS {
            self.stats.flows_dropped += 1;
            return None;
        }
        let id = self.flows.len() as FlowId;
        // The kernel logs a connect once it is established, so a TCP flow is born open.
        let state = match key.proto {
            Proto::Udp => FlowState::Datagram,
            Proto::Tcp => FlowState::Established,
        };
        let loopback = is_loopback(key.remote.ip());
        let name = self.resolve_name(key.remote.ip(), owner);
        self.flows.push(Flow {
            id,
            key,
            owner,
            state,
            inbound: op == NetOp::Accept,
            up: Counter::default(),
            down: Counter::default(),
            first_seen: ts,
            last_seen: ts,
            name,
            loopback,
            pre_existing: false,
        });
        self.flow_index.insert((owner, key), id);
        self.flow_by_addr.insert(key, id);
        self.foreign
            .remove(&pair_key(key.proto, key.local, key.remote));
        self.flows_by_owner.entry(owner).or_default().push(id);
        self.flows_by_remote
            .entry(key.remote.ip())
            .or_default()
            .push(id);
        if loopback {
            self.loopback.flows += 1;
        } else if let Some(node) = self.procs.get_mut(&owner) {
            node.totals.flows += 1;
        }
        self.replay_parked_packets(id, key);
        Some(id)
    }

    /// Best DNS hint for `ip` from `owner`'s point of view: its own lookups beat the tree's,
    /// which beat the rest of the machine's; newest wins within a scope.
    fn resolve_name(&self, ip: IpAddr, owner: ProcessKey) -> NameHint {
        let Some(hints) = self.dns.get(&ip) else {
            return NameHint::None;
        };
        let mut best: Option<(DnsScope, Timestamp, &Arc<str>)> = None;
        for h in hints {
            let scope = if h.pid == owner.pid {
                DnsScope::Process
            } else if h.key.map(|k| self.is_tracked(k)).unwrap_or(false) {
                DnsScope::Tree
            } else {
                DnsScope::Machine
            };
            let candidate = (scope, h.ts, &h.name);
            if best.map(|b| (candidate.0, candidate.1) > (b.0, b.1)).unwrap_or(true) {
                best = Some(candidate);
            }
        }
        match best {
            Some((scope, _, name)) => NameHint::Dns {
                name: name.clone(),
                scope,
            },
            None => NameHint::None,
        }
    }

    fn on_dns(&mut self, ts: Timestamp, pid: u32, name: &str, addrs: &[IpAddr]) {
        let name = name.trim().trim_end_matches('.').to_lowercase();
        if name.is_empty() || addrs.is_empty() {
            return;
        }
        let name: Arc<str> = name.into();
        let key = self.live_by_pid.get(&pid).copied();
        for &ip in addrs {
            if !is_resolvable_target(ip) {
                continue;
            }
            if !self.dns.contains_key(&ip) && self.dns.len() >= MAX_DNS_IPS {
                continue;
            }
            let hints = self.dns.entry(ip).or_default();
            if let Some(h) = hints.iter_mut().find(|h| h.name == name && h.pid == pid) {
                h.ts = h.ts.max(ts);
                h.key = key.or(h.key);
            } else {
                hints.insert(
                    0,
                    DnsHint {
                        name: name.clone(),
                        pid,
                        key,
                        ts,
                    },
                );
                hints.truncate(DNS_HINTS_PER_IP);
            }
            // Flows already talking to this address may now have a better name.
            if let Some(ids) = self.flows_by_remote.get(&ip).cloned() {
                for id in ids {
                    let owner = self.flows[id as usize].owner;
                    let hint = self.resolve_name(ip, owner);
                    let flow = &mut self.flows[id as usize];
                    if hint.rank() > flow.name.rank() {
                        flow.name = hint;
                        self.dirty = true;
                    }
                }
            }
        }
        self.stats.dns_hints = self.dns.len();
    }

    // ---- parking -------------------------------------------------------------------------

    fn park(&mut self, pid: u32, ts: Timestamp, ev: RawEvent) {
        if self.parked_count >= PARK_MAX {
            self.stats.unattributed += 1;
            return;
        }
        self.parked
            .entry(pid)
            .or_default()
            .push((ts + PARK_WINDOW_NS, ev));
        self.parked_count += 1;
        self.stats.parked = self.parked_count;
    }

    fn retry_parked(&mut self, pid: u32) {
        let Some(list) = self.parked.remove(&pid) else {
            return;
        };
        self.parked_count -= list.len();
        for (_, ev) in list {
            if let RawEvent::Net {
                ts,
                pid,
                proto,
                op,
                src,
                dst,
                size,
            } = ev
            {
                self.on_net(ts, pid, proto, op, src, dst, size, true);
            }
        }
        self.stats.parked = self.parked_count;
    }

    /// Parked events whose deadline is at or before `clock` become unattributed. [`Engine::release`]
    /// calls this with the newest event timestamp; the live engine thread also calls it with
    /// wall time when the stream goes idle, so a child that never gets a Start does not hold
    /// its events forever. Replays and tests only ever use event time.
    pub fn expire_parked(&mut self, clock: Timestamp) {
        while self.expire_front_packet(Some(clock)) {}
        if self.recent_exit.len() > RECENT_EXIT_PRUNE_AT {
            self.recent_exit
                .retain(|_, (_, exit_ts)| *exit_ts + EXIT_GRACE_NS > clock);
        }
        if self.parked.is_empty() {
            return;
        }
        let threshold = clock;
        let mut expired = 0usize;
        self.parked.retain(|_, list| {
            let before = list.len();
            list.retain(|(deadline, _)| *deadline > threshold);
            expired += before - list.len();
            !list.is_empty()
        });
        if expired > 0 {
            self.parked_count -= expired;
            self.stats.parked_expired += expired as u64;
            self.stats.unattributed += expired as u64;
            self.stats.parked = self.parked_count;
            self.dirty = true;
        }
    }

    // ---- commands ------------------------------------------------------------------------

    fn attach(
        &mut self,
        root_pid: u32,
        processes: &[SnapshotProcess],
        connections: &[OpenConnection],
    ) {
        self.reset();
        let ts = now();
        self.merge_processes(processes, ts);
        let Some(root) = self.live_by_pid.get(&root_pid).copied() else {
            log::warn!("attach: pid {root_pid} not in snapshot");
            return;
        };
        if let Some(node) = self.procs.get_mut(&root) {
            node.tracked = true;
            node.root = true;
            node.parent = None;
            self.target = Some(format!("{} ({})", node.name, node.key.pid));
        }
        self.roots.push(root);
        self.track_descendants();
        self.seed_connections(connections, ts);
        self.dirty = true;
    }

    /// Catch up with the machine after a pause in the capture: the target stays, processes
    /// that are gone are closed, new children join, and the open connections are what the
    /// connection table says they are.
    fn resync(&mut self, processes: &[SnapshotProcess], connections: Option<&[OpenConnection]>) {
        let ts = now();
        let present: HashMap<u32, Option<Timestamp>> =
            processes.iter().map(|p| (p.pid, p.create_time)).collect();
        let gone: Vec<ProcessKey> = self
            .live_by_pid
            .values()
            .copied()
            .filter(|k| match present.get(&k.pid) {
                None => true,
                Some(None) => false,
                Some(Some(start)) => (start - k.start).abs() >= MERGE_SLACK_NS,
            })
            .collect();
        for k in gone {
            self.close(k, ts, None);
        }
        self.merge_processes(processes, ts);
        self.track_descendants();
        if let Some(open) = connections {
            let open_now: HashSet<(u32, FlowKey)> = open.iter().map(|c| (c.pid, c.key())).collect();
            for f in &mut self.flows {
                if f.state == FlowState::Established && !open_now.contains(&(f.owner.pid, f.key)) {
                    f.state = FlowState::Closed;
                }
            }
            self.seed_connections(open, ts);
        }
        self.dirty = true;
    }

    /// Add every process of a system snapshot that is not known yet, untracked, linked to its
    /// parent when the parent is older than the child.
    fn merge_processes(&mut self, processes: &[SnapshotProcess], ts: Timestamp) {
        let mut added: Vec<(ProcessKey, u32)> = Vec::new();
        for p in processes {
            let start = p.create_time.unwrap_or(ts);
            if let Some(known) = self.live_by_pid.get(&p.pid).copied() {
                if p.create_time.is_none() || (known.start - start).abs() < MERGE_SLACK_NS {
                    continue;
                }
                self.close(known, ts, None);
            }
            let key = ProcessKey { pid: p.pid, start };
            self.procs.insert(
                key,
                ProcessNode {
                    key,
                    parent: None,
                    name: p.name.clone(),
                    image_path: p.image_path.clone(),
                    cmdline: p.cmdline.clone(),
                    session_id: p.session_id,
                    elevated: None,
                    started: start,
                    exited: None,
                    exit_code: None,
                    tracked: false,
                    root: false,
                    totals: Totals::default(),
                    subtree: Totals::default(),
                    children: Vec::new(),
                },
            );
            self.live_by_pid.insert(p.pid, key);
            added.push((key, p.parent_pid));
        }
        // Parents only once everything is in: the snapshot is in no particular order.
        for (key, parent_pid) in added {
            let parent = self
                .resolve_parent(parent_pid, key.start)
                .filter(|p| p.pid != key.pid);
            if let Some(node) = self.procs.get_mut(&key) {
                node.parent = parent;
            }
        }
    }

    /// Mark every descendant of a tracked process as tracked. Children of children until
    /// nothing changes.
    fn track_descendants(&mut self) {
        loop {
            let found: Vec<ProcessKey> = self
                .procs
                .values()
                .filter(|n| !n.tracked && n.parent.is_some_and(|p| self.is_tracked(p)))
                .map(|n| n.key)
                .collect();
            if found.is_empty() {
                return;
            }
            for k in found {
                if let Some(n) = self.procs.get_mut(&k) {
                    n.tracked = true;
                }
            }
        }
    }

    /// Flows for connections that were open before anything was listening. Their bytes count
    /// from here on.
    fn seed_connections(&mut self, connections: &[OpenConnection], ts: Timestamp) {
        for c in connections {
            let Some(owner) = self.live_by_pid.get(&c.pid).copied() else {
                continue;
            };
            if !self.is_tracked(owner) {
                continue;
            }
            let key = c.key();
            let known = self
                .flow_index
                .get(&(owner, key))
                .is_some_and(|&id| self.flows[id as usize].state != FlowState::Closed);
            if known {
                continue;
            }
            let op = if c.inbound { NetOp::Accept } else { NetOp::Connect };
            if let Some(id) = self.create_flow(key, owner, ts, op) {
                self.flows[id as usize].pre_existing = true;
            }
        }
    }

    fn launch(
        &mut self,
        pid: u32,
        create_time: Timestamp,
        name: String,
        image_path: Option<String>,
        cmdline: Option<String>,
    ) {
        // The rest of the machine is still running and only announces itself when a session
        // starts, so what is known about it has to survive the change of target. Otherwise
        // every other program's traffic would be parked and counted as unattributed.
        let mut procs = std::mem::take(&mut self.procs);
        let live_by_pid = std::mem::take(&mut self.live_by_pid);
        let recent_exit = std::mem::take(&mut self.recent_exit);
        self.reset();
        procs.retain(|_, n| n.is_live());
        for n in procs.values_mut() {
            n.tracked = false;
            n.root = false;
            n.totals = Totals::default();
        }
        self.procs = procs;
        self.live_by_pid = live_by_pid;
        self.recent_exit = recent_exit;
        let key = ProcessKey {
            pid,
            start: create_time,
        };
        self.procs.insert(
            key,
            ProcessNode {
                key,
                parent: None,
                name: name.clone(),
                image_path,
                cmdline,
                session_id: None,
                elevated: None,
                started: create_time,
                exited: None,
                exit_code: None,
                tracked: true,
                root: true,
                totals: Totals::default(),
                subtree: Totals::default(),
                children: Vec::new(),
            },
        );
        self.live_by_pid.insert(pid, key);
        self.expected.insert(pid);
        self.roots.push(key);
        self.target = Some(format!("{name} ({pid})"));
        self.dirty = true;
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn stats(&self) -> &EngineStats {
        &self.stats
    }

    /// Build a snapshot of the tracked processes and their flows. Clears the dirty flag.
    pub fn snapshot(&mut self) -> Snapshot {
        self.generation += 1;
        self.dirty = false;

        let mut nodes: HashMap<ProcessKey, ProcessNode> = self
            .procs
            .values()
            .filter(|n| n.tracked)
            .map(|n| (n.key, n.clone()))
            .collect();
        // Children lists.
        let keys: Vec<ProcessKey> = nodes.keys().copied().collect();
        for k in &keys {
            if let Some(p) = nodes[k].parent {
                if let Some(parent) = nodes.get_mut(&p) {
                    parent.children.push(*k);
                }
            }
        }
        for n in nodes.values_mut() {
            n.children.sort_by_key(|c| (c.start, c.pid));
        }
        // Subtree totals, bottom-up: process nodes ordered by depth descending.
        let mut order: Vec<ProcessKey> = Vec::with_capacity(nodes.len());
        let mut stack: Vec<ProcessKey> = self.roots.clone();
        while let Some(k) = stack.pop() {
            if let Some(n) = nodes.get(&k) {
                order.push(k);
                stack.extend(n.children.iter().copied());
            }
        }
        for k in order.iter().rev() {
            let (own, children) = {
                let n = &nodes[k];
                (n.totals, n.children.clone())
            };
            let mut sub = own;
            for c in children {
                if let Some(cn) = nodes.get(&c) {
                    sub.add(&cn.subtree);
                }
            }
            if let Some(n) = nodes.get_mut(k) {
                n.subtree = sub;
            }
        }

        self.stats.processes_known = self.procs.len();
        self.stats.processes_tracked = nodes.len();
        self.stats.processes_live_tracked = nodes.values().filter(|n| n.is_live()).count();
        self.stats.flows_total = self.flows.len();
        self.stats.flows_open = self
            .flows
            .iter()
            .filter(|f| f.state != FlowState::Closed)
            .count();
        self.stats.parked = self.parked_count;
        self.stats.dns_hints = self.dns.len();
        self.stats.packets_parked = self.packet_park_count;
        self.stats.packets_stored = self.store.len();
        self.stats.packet_store_bytes = self.store.bytes();
        self.stats.packets_evicted = self.store.evicted;

        Snapshot {
            generation: self.generation,
            capture: self.capture.clone(),
            target: self.target.clone(),
            roots: self.roots.clone(),
            nodes,
            flows: self.flows.clone(),
            loopback: self.loopback,
            timeline: self.timeline.snapshot(),
            stats: self.stats.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: i64 = 1_000_000_000;

    fn start(ts: i64, pid: u32, parent: u32, image: &str, cmd: Option<&str>) -> RawEvent {
        RawEvent::ProcessStart {
            ts,
            pid,
            parent_pid: parent,
            image: image.to_string(),
            cmdline: cmd.map(str::to_string),
            create_time: None,
            session_id: Some(1),
            elevated: None,
            rundown: false,
            source: ProcessEventSource::KernelClassic,
        }
    }

    fn end(ts: i64, pid: u32) -> RawEvent {
        RawEvent::ProcessEnd {
            ts,
            pid,
            exit_code: Some(0),
            create_time: None,
        }
    }

    fn snap(pid: u32, parent: u32, name: &str, create: i64) -> SnapshotProcess {
        SnapshotProcess {
            pid,
            parent_pid: parent,
            name: name.into(),
            image_path: None,
            cmdline: None,
            create_time: Some(create),
            session_id: Some(1),
        }
    }

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn net(ts: i64, pid: u32, proto: Proto, op: NetOp, src: &str, dst: &str, size: u32) -> RawEvent {
        RawEvent::Net {
            ts,
            pid,
            proto,
            op,
            src: sa(src),
            dst: sa(dst),
            size,
        }
    }

    fn dns(ts: i64, pid: u32, name: &str, ips: &[&str]) -> RawEvent {
        RawEvent::Dns {
            ts,
            pid,
            name: name.into(),
            addrs: ips.iter().map(|s| s.parse().unwrap()).collect(),
            source: DnsSource::QueryCompleted,
        }
    }

    /// Root pid 1 launched at t=0, child pid 2 started at t=1 s.
    fn engine_with_child() -> Engine {
        let mut e = Engine::new();
        e.command(Command::Launch {
            pid: 1,
            create_time: 0,
            name: "root.exe".into(),
            image_path: None,
            cmdline: None,
        });
        e.apply(start(S, 2, 1, "child.exe", None));
        e
    }

    const LOCAL: &str = "10.0.0.2:51000";
    const REMOTE: &str = "93.184.216.34:443";

    #[test]
    fn launched_root_merges_with_its_start_event_and_tracks_children() {
        let mut e = Engine::new();
        e.command(Command::Launch {
            pid: 100,
            create_time: 10 * S,
            name: "cmd.exe".into(),
            image_path: Some("C:\\W\\cmd.exe".into()),
            cmdline: None,
        });
        e.apply(start(
            10 * S + 1000,
            100,
            7,
            "cmd.exe",
            Some("cmd.exe /c ping"),
        ));
        e.apply(start(
            11 * S,
            200,
            100,
            "ping.exe",
            Some("ping -n 2 127.0.0.1"),
        ));
        e.apply(start(11 * S, 999, 1, "unrelated.exe", None));
        e.apply(end(12 * S, 200));
        let s = e.snapshot();
        assert_eq!(s.roots.len(), 1);
        assert_eq!(s.nodes.len(), 2, "only root and its child are tracked");
        let root = &s.nodes[&s.roots[0]];
        assert_eq!(root.cmdline.as_deref(), Some("cmd.exe /c ping"));
        assert_eq!(root.children.len(), 1);
        let child = &s.nodes[&root.children[0]];
        assert_eq!(child.name, "ping.exe");
        assert_eq!(child.exited, Some(12 * S));
        assert_eq!(s.stats.processes_live_tracked, 1);
    }

    #[test]
    fn pid_reuse_creates_a_new_incarnation() {
        let mut e = Engine::new();
        e.command(Command::Launch {
            pid: 1,
            create_time: 0,
            name: "root".into(),
            image_path: None,
            cmdline: None,
        });
        e.apply(start(S, 50, 1, "a.exe", None));
        e.apply(end(2 * S, 50));
        e.apply(start(60 * S, 50, 1, "b.exe", None));
        let s = e.snapshot();
        let names: Vec<&str> = s.nodes.values().map(|n| n.name.as_str()).collect();
        assert!(names.contains(&"a.exe") && names.contains(&"b.exe"));
        assert_eq!(s.nodes.len(), 3);
        let a = s.nodes.values().find(|n| n.name == "a.exe").unwrap();
        let b = s.nodes.values().find(|n| n.name == "b.exe").unwrap();
        assert_ne!(a.key, b.key);
        assert!(a.exited.is_some() && b.exited.is_none());
    }

    #[test]
    fn reused_parent_pid_does_not_adopt_a_child() {
        let mut e = Engine::new();
        e.command(Command::Launch {
            pid: 1,
            create_time: 0,
            name: "root".into(),
            image_path: None,
            cmdline: None,
        });
        // Child 20 is created by 30 at t=5, but the 30 we know started at t=100 (reused PID).
        e.apply(start(100 * S, 30, 1, "later-parent.exe", None));
        e.apply(start(5 * S, 20, 30, "orphan.exe", None));
        let s = e.snapshot();
        let orphan = s.nodes.values().find(|n| n.name == "orphan.exe");
        assert!(
            orphan.is_none(),
            "orphan must not be tracked through a reused parent PID"
        );
    }

    #[test]
    fn missed_end_is_closed_when_pid_comes_back() {
        let mut e = Engine::new();
        e.command(Command::Launch {
            pid: 1,
            create_time: 0,
            name: "root".into(),
            image_path: None,
            cmdline: None,
        });
        e.apply(start(S, 50, 1, "a.exe", None));
        e.apply(start(30 * S, 50, 1, "b.exe", None));
        let s = e.snapshot();
        let a = s.nodes.values().find(|n| n.name == "a.exe").unwrap();
        assert_eq!(a.exited, Some(30 * S));
    }

    #[test]
    fn attach_builds_tree_from_snapshot_and_ignores_stale_parent_links() {
        let mut e = Engine::new();
        let procs = vec![
            snap(4, 0, "System", 0),
            snap(500, 4, "explorer.exe", 10 * S),
            snap(600, 500, "target.exe", 20 * S),
            snap(610, 600, "child.exe", 25 * S),
            snap(620, 610, "grandchild.exe", 26 * S),
            // 700 claims parent 610 but was created before 610 existed: stale PID.
            snap(700, 610, "stale.exe", S),
        ];
        e.command(Command::Attach {
            root_pid: 600,
            processes: procs,
            connections: Vec::new(),
        });
        let s = e.snapshot();
        let mut names: Vec<&str> = s.nodes.values().map(|n| n.name.as_str()).collect();
        names.sort();
        assert_eq!(names, vec!["child.exe", "grandchild.exe", "target.exe"]);
        assert_eq!(s.target.as_deref(), Some("target.exe (600)"));
    }

    #[test]
    fn rundown_merges_into_attached_snapshot_and_fills_command_line() {
        let mut e = Engine::new();
        e.command(Command::Attach {
            root_pid: 600,
            processes: vec![snap(600, 4, "target.exe", 20 * S)],
            connections: Vec::new(),
        });
        e.apply(RawEvent::ProcessStart {
            ts: 50 * S,
            pid: 600,
            parent_pid: 4,
            image: "target.exe".into(),
            cmdline: Some("target.exe --flag".into()),
            create_time: Some(20 * S),
            session_id: Some(1),
            elevated: Some(false),
            rundown: true,
            source: ProcessEventSource::KernelClassic,
        });
        let s = e.snapshot();
        assert_eq!(s.nodes.len(), 1);
        let n = s.nodes.values().next().unwrap();
        assert_eq!(n.cmdline.as_deref(), Some("target.exe --flag"));
        assert_eq!(n.elevated, Some(false));
    }

    #[test]
    fn reorder_buffer_applies_out_of_order_events_correctly() {
        let mut e = Engine::new();
        e.command(Command::Launch {
            pid: 1,
            create_time: 0,
            name: "root".into(),
            image_path: None,
            cmdline: None,
        });
        // Child start arrives after its parent's... but parent start arrives later in time order.
        e.push_event(start(5 * S + 10, 20, 10, "grandchild.exe", None));
        e.push_event(start(5 * S, 10, 1, "child.exe", None));
        e.push_event(end(9 * S, 20));
        assert_eq!(
            e.release(false),
            2,
            "events older than the window are released"
        );
        assert_eq!(e.release(true), 1);
        let s = e.snapshot();
        assert_eq!(s.nodes.len(), 3);
        let gc = s
            .nodes
            .values()
            .find(|n| n.name == "grandchild.exe")
            .unwrap();
        assert!(gc.tracked);
        assert_eq!(gc.exited, Some(9 * S));
        assert!(s.stats.reordered >= 1);
    }

    #[test]
    fn subtree_totals_roll_up() {
        let mut e = Engine::new();
        e.command(Command::Launch {
            pid: 1,
            create_time: 0,
            name: "root".into(),
            image_path: None,
            cmdline: None,
        });
        e.apply(start(S, 2, 1, "child.exe", None));
        e.apply(start(2 * S, 3, 2, "grandchild.exe", None));
        let gc = e.live_by_pid[&3];
        e.procs.get_mut(&gc).unwrap().totals = Totals {
            bytes_up: 10,
            bytes_down: 20,
            flows: 1,
        };
        let s = e.snapshot();
        let root = &s.nodes[&s.roots[0]];
        assert_eq!(root.subtree.bytes(), 30);
        assert_eq!(root.subtree.flows, 1);
        assert_eq!(root.totals.bytes(), 0);
    }

    // ---- flows ---------------------------------------------------------------------------

    #[test]
    fn send_and_recv_make_one_flow_with_bytes_both_ways() {
        let mut e = engine_with_child();
        e.apply(net(2 * S, 2, Proto::Tcp, NetOp::Connect, LOCAL, REMOTE, 0));
        e.apply(net(2 * S + 1, 2, Proto::Tcp, NetOp::Send, LOCAL, REMOTE, 100));
        // Receive: the socket's view, local is still the source.
        e.apply(net(2 * S + 2, 2, Proto::Tcp, NetOp::Recv, LOCAL, REMOTE, 300));
        let s = e.snapshot();
        assert_eq!(s.flows.len(), 1);
        let f = &s.flows[0];
        assert_eq!(f.key.local, sa(LOCAL));
        assert_eq!(f.key.remote, sa(REMOTE));
        assert_eq!((f.up.bytes, f.down.bytes), (100, 300));
        assert_eq!((f.up.events, f.down.events), (1, 1));
        assert_eq!(f.state, FlowState::Established);
        assert!(!f.inbound);
        assert_eq!(f.first_seen, 2 * S);
        assert_eq!(f.last_seen, 2 * S + 2);
        assert_eq!(s.stats.direction_swapped, 0);
        let child = s.nodes.values().find(|n| n.name == "child.exe").unwrap();
        assert_eq!(child.totals.bytes_up, 100);
        assert_eq!(child.totals.bytes_down, 300);
        assert_eq!(child.totals.flows, 1);
        let root = &s.nodes[&s.roots[0]];
        assert_eq!(root.subtree.bytes(), 400);
        assert_eq!(root.subtree.flows, 1);
    }

    #[test]
    fn recv_written_per_packet_is_matched_by_swapping_and_counted() {
        let mut e = engine_with_child();
        e.apply(net(2 * S, 2, Proto::Tcp, NetOp::Send, LOCAL, REMOTE, 100));
        // Same flow, but the provider wrote the remote end as saddr on a receive.
        e.apply(net(2 * S + 1, 2, Proto::Tcp, NetOp::Recv, REMOTE, LOCAL, 50));
        let s = e.snapshot();
        assert_eq!(s.flows.len(), 1);
        assert_eq!(s.flows[0].down.bytes, 50);
        assert_eq!(s.stats.direction_swapped, 1);
    }

    #[test]
    fn untracked_pid_is_ignored_and_unknown_pid_is_parked_until_its_start() {
        let mut e = engine_with_child();
        e.apply(start(S, 999, 4, "other.exe", None));
        e.apply(net(2 * S, 999, Proto::Tcp, NetOp::Send, LOCAL, REMOTE, 10));
        // PID 77 is unknown: its Start arrives half a second later.
        e.apply(net(3 * S, 77, Proto::Udp, NetOp::Send, "10.0.0.2:5353", "8.8.8.8:53", 40));
        assert_eq!(e.stats().parked, 1);
        e.apply(start(3 * S + S / 2, 77, 2, "grandchild.exe", None));
        let s = e.snapshot();
        assert_eq!(s.stats.ignored_untracked, 1);
        assert_eq!(s.stats.parked, 0);
        assert_eq!(s.stats.unattributed, 0);
        assert_eq!(s.flows.len(), 1);
        let f = &s.flows[0];
        assert_eq!(f.owner.pid, 77);
        assert_eq!(f.state, FlowState::Datagram);
        assert_eq!(f.up.bytes, 40);
        let gc = s.nodes.values().find(|n| n.name == "grandchild.exe").unwrap();
        assert_eq!(gc.totals.bytes_up, 40);
    }

    #[test]
    fn parked_events_expire_as_unattributed() {
        let mut e = engine_with_child();
        e.push_event(net(2 * S, 88, Proto::Tcp, NetOp::Send, LOCAL, REMOTE, 10));
        e.release(true);
        assert_eq!(e.stats().parked, 1, "still inside the parking window");
        e.expire_parked(2 * S + PARK_WINDOW_NS - 1);
        assert_eq!(e.stats().parked, 1, "deadline not reached yet");
        // Time moves on past the window without a Start for 88.
        e.push_event(net(2 * S + PARK_WINDOW_NS + 1, 2, Proto::Tcp, NetOp::Send, LOCAL, REMOTE, 1));
        e.release(true);
        let s = e.snapshot();
        assert_eq!(s.stats.parked, 0);
        assert_eq!(s.stats.parked_expired, 1);
        assert_eq!(s.stats.unattributed, 1);
        assert_eq!(s.flows.len(), 1, "only the tracked process's flow exists");
    }

    #[test]
    fn dns_hints_name_flows_by_scope() {
        let mut e = engine_with_child();
        e.apply(start(S, 3, 1, "sibling.exe", None));
        e.apply(start(S, 500, 4, "svchost.exe", None));
        let ip = "93.184.216.34";
        e.apply(dns(S + 1, 500, "machine.example.net", &[ip]));
        e.apply(dns(S + 2, 2, "own.example.com.", &[ip]));
        // Child 2 resolved it itself.
        e.apply(net(2 * S, 2, Proto::Tcp, NetOp::Send, LOCAL, REMOTE, 1));
        // Sibling 3 did not, but a tracked process did.
        e.apply(net(2 * S, 3, Proto::Tcp, NetOp::Send, "10.0.0.2:51001", REMOTE, 1));
        // Only svchost knows this one.
        e.apply(dns(S + 3, 500, "cdn.example.org", &["23.1.2.3"]));
        e.apply(net(2 * S, 3, Proto::Tcp, NetOp::Send, "10.0.0.2:51002", "23.1.2.3:443", 1));
        let s = e.snapshot();
        assert_eq!(
            s.flows[0].name,
            NameHint::Dns {
                name: "own.example.com".into(),
                scope: DnsScope::Process
            }
        );
        assert_eq!(
            s.flows[1].name,
            NameHint::Dns {
                name: "own.example.com".into(),
                scope: DnsScope::Tree
            }
        );
        assert_eq!(
            s.flows[2].name,
            NameHint::Dns {
                name: "cdn.example.org".into(),
                scope: DnsScope::Machine
            }
        );
    }

    #[test]
    fn late_dns_answer_names_an_existing_flow() {
        let mut e = engine_with_child();
        e.apply(net(2 * S, 2, Proto::Tcp, NetOp::Send, LOCAL, REMOTE, 1));
        assert_eq!(e.snapshot().flows[0].name, NameHint::None);
        e.apply(dns(2 * S + 1, 2, "late.example.com", &["93.184.216.34"]));
        let s = e.snapshot();
        assert_eq!(s.flows[0].name.name(), Some("late.example.com"));
        assert_eq!(s.stats.dns_hints, 1);
    }

    #[test]
    fn disconnect_closes_and_a_new_connect_on_the_same_tuple_is_a_new_flow() {
        let mut e = engine_with_child();
        e.apply(net(2 * S, 2, Proto::Tcp, NetOp::Connect, LOCAL, REMOTE, 0));
        assert_eq!(
            e.snapshot().flows[0].state,
            FlowState::Established,
            "the kernel logs a connect once it is established"
        );
        e.apply(net(2 * S + 1, 2, Proto::Tcp, NetOp::Send, LOCAL, REMOTE, 5));
        e.apply(net(3 * S, 2, Proto::Tcp, NetOp::Disconnect, LOCAL, REMOTE, 0));
        e.apply(net(9 * S, 2, Proto::Tcp, NetOp::Connect, LOCAL, REMOTE, 0));
        e.apply(net(9 * S + 1, 2, Proto::Tcp, NetOp::Send, LOCAL, REMOTE, 7));
        let s = e.snapshot();
        assert_eq!(s.flows.len(), 2);
        assert_eq!(s.flows[0].state, FlowState::Closed);
        assert_eq!(s.flows[0].up.bytes, 5);
        assert_eq!(s.flows[1].state, FlowState::Established);
        assert_eq!(s.flows[1].up.bytes, 7);
        assert_eq!(s.stats.flows_open, 1);
        let child = s.nodes.values().find(|n| n.name == "child.exe").unwrap();
        assert_eq!(child.totals.flows, 2);
    }

    #[test]
    fn accepted_connection_is_inbound() {
        let mut e = engine_with_child();
        // Accept, like every other event, with the local end in saddr.
        e.apply(net(2 * S, 2, Proto::Tcp, NetOp::Accept, "10.0.0.2:8080", "10.0.0.9:40000", 0));
        e.apply(net(2 * S + 1, 2, Proto::Tcp, NetOp::Recv, "10.0.0.2:8080", "10.0.0.9:40000", 12));
        let s = e.snapshot();
        let f = &s.flows[0];
        assert!(f.inbound);
        assert_eq!(f.key.local, sa("10.0.0.2:8080"));
        assert_eq!(f.key.remote, sa("10.0.0.9:40000"));
        assert_eq!(f.down.bytes, 12);
        assert_eq!(s.stats.direction_swapped, 0);
    }

    #[test]
    fn loopback_flows_are_flagged_and_kept_out_of_node_totals() {
        let mut e = engine_with_child();
        e.apply(net(2 * S, 2, Proto::Tcp, NetOp::Send, "127.0.0.1:50000", "127.0.0.1:9000", 64));
        e.apply(net(2 * S, 2, Proto::Tcp, NetOp::Send, "[::1]:50001", "[::1]:9000", 8));
        e.apply(net(2 * S, 2, Proto::Tcp, NetOp::Send, LOCAL, REMOTE, 1));
        let s = e.snapshot();
        assert_eq!(s.flows.iter().filter(|f| f.loopback).count(), 2);
        assert_eq!(s.loopback.flows, 2);
        assert_eq!(s.loopback.bytes_up, 72);
        let child = s.nodes.values().find(|n| n.name == "child.exe").unwrap();
        assert_eq!(child.totals.flows, 1);
        assert_eq!(child.totals.bytes_up, 1);
    }

    #[test]
    fn mapped_ipv4_addresses_collapse_onto_the_ipv4_flow() {
        let mut e = engine_with_child();
        e.apply(net(2 * S, 2, Proto::Tcp, NetOp::Send, LOCAL, REMOTE, 1));
        e.apply(net(
            2 * S + 1,
            2,
            Proto::Tcp,
            NetOp::Recv,
            "[::ffff:10.0.0.2]:51000",
            "[::ffff:93.184.216.34]:443",
            9,
        ));
        let s = e.snapshot();
        assert_eq!(s.flows.len(), 1);
        assert_eq!(s.flows[0].down.bytes, 9);
    }

    #[test]
    fn events_shortly_after_process_exit_still_count_and_close_the_flow() {
        let mut e = engine_with_child();
        e.apply(net(2 * S, 2, Proto::Tcp, NetOp::Connect, LOCAL, REMOTE, 0));
        e.apply(net(2 * S + 1, 2, Proto::Tcp, NetOp::Send, LOCAL, REMOTE, 100));
        e.apply(end(3 * S, 2));
        // The kernel logs the socket's last receive and its Disconnect after the End.
        e.apply(net(3 * S + 1_000_000, 2, Proto::Tcp, NetOp::Recv, LOCAL, REMOTE, 300));
        e.apply(net(3 * S + 2_000_000, 2, Proto::Tcp, NetOp::Disconnect, LOCAL, REMOTE, 0));
        let s = e.snapshot();
        assert_eq!(s.flows.len(), 1);
        assert_eq!(s.flows[0].state, FlowState::Closed);
        assert_eq!(s.flows[0].down.bytes, 300);
        assert_eq!(s.stats.unattributed, 0);
        assert_eq!(s.stats.parked, 0);
        let child = s.nodes.values().find(|n| n.name == "child.exe").unwrap();
        assert_eq!(child.totals.bytes_down, 300);
        // Well after the grace window the PID means nothing any more.
        e.apply(net(3 * S + EXIT_GRACE_NS + 1, 2, Proto::Tcp, NetOp::Send, LOCAL, REMOTE, 1));
        assert_eq!(e.stats().parked, 1);
    }

    #[test]
    fn open_flows_close_when_their_process_exits() {
        let mut e = engine_with_child();
        e.apply(net(2 * S, 2, Proto::Tcp, NetOp::Connect, LOCAL, REMOTE, 0));
        e.apply(net(2 * S, 2, Proto::Udp, NetOp::Send, "10.0.0.2:5353", "8.8.8.8:53", 40));
        assert_eq!(e.snapshot().stats.flows_open, 2);
        e.apply(end(3 * S, 2));
        let s = e.snapshot();
        assert_eq!(s.flows[0].state, FlowState::Closed);
        assert_eq!(s.flows[0].last_seen, 3 * S);
        assert_eq!(s.flows[1].state, FlowState::Closed, "the socket went with the process");
        assert_eq!(s.stats.flows_open, 0);
    }

    #[test]
    fn a_reused_pid_after_exit_belongs_to_the_new_process() {
        let mut e = engine_with_child();
        e.apply(net(2 * S, 2, Proto::Tcp, NetOp::Send, LOCAL, REMOTE, 1));
        e.apply(end(3 * S, 2));
        e.apply(start(4 * S, 2, 1, "again.exe", None));
        e.apply(net(4 * S + 1, 2, Proto::Tcp, NetOp::Send, "10.0.0.2:52000", REMOTE, 7));
        let s = e.snapshot();
        assert_eq!(s.flows.len(), 2);
        assert_eq!(s.flows[1].owner.start, 4 * S);
        let again = s.nodes.values().find(|n| n.name == "again.exe").unwrap();
        assert_eq!(again.totals.bytes_up, 7);
    }

    // ---- packets -------------------------------------------------------------------------

    use super::super::wire::testutil::{dns_answer_a, eth, hello_bytes, ipv4, tcp, udp};

    fn v4(s: &str) -> [u8; 4] {
        s.parse::<std::net::Ipv4Addr>().unwrap().octets()
    }

    fn tcp_pkt(ts: i64, src: &str, dst: &str, seq: u32, payload: &[u8]) -> RawPacket {
        let (s, d): (SocketAddr, SocketAddr) = (src.parse().unwrap(), dst.parse().unwrap());
        let frame = eth(
            0x0800,
            &ipv4(6, v4(&s.ip().to_string()), v4(&d.ip().to_string()), &tcp(s.port(), d.port(), seq, 0x18, payload)),
        );
        let meta = wire::parse_frame(&frame).unwrap();
        RawPacket {
            ts,
            if_index: 1,
            dir: PacketDir::Unknown,
            truncated: false,
            frame: frame.into_boxed_slice(),
            meta,
        }
    }

    fn udp_pkt(ts: i64, src: &str, dst: &str, payload: &[u8]) -> RawPacket {
        let (s, d): (SocketAddr, SocketAddr) = (src.parse().unwrap(), dst.parse().unwrap());
        let frame = eth(
            0x0800,
            &ipv4(17, v4(&s.ip().to_string()), v4(&d.ip().to_string()), &udp(s.port(), d.port(), payload)),
        );
        let meta = wire::parse_frame(&frame).unwrap();
        RawPacket {
            ts,
            if_index: 1,
            dir: PacketDir::Unknown,
            truncated: false,
            frame: frame.into_boxed_slice(),
            meta,
        }
    }

    #[test]
    fn packets_count_wire_bytes_by_direction_and_are_stored() {
        let mut e = engine_with_child();
        e.apply(net(2 * S, 2, Proto::Tcp, NetOp::Send, LOCAL, REMOTE, 10));
        let up = tcp_pkt(2 * S + 1, LOCAL, REMOTE, 1, b"0123456789");
        let down = tcp_pkt(2 * S + 2, REMOTE, LOCAL, 1, b"abc");
        let (ulen, dlen) = (up.frame.len() as u64, down.frame.len() as u64);
        e.handle_packet(up);
        e.handle_packet(down);
        let s = e.snapshot();
        let f = &s.flows[0];
        assert_eq!((f.up.wire, f.up.packets), (ulen, 1));
        assert_eq!((f.down.wire, f.down.packets), (dlen, 1));
        assert_eq!(f.up.bytes, 10, "socket bytes untouched");
        assert_eq!(s.stats.packets_matched, 2);
        assert_eq!(s.stats.packets_stored, 2);
        assert_eq!(e.packet_store().iter().filter(|p| p.dir == FlowDir::Down).count(), 1);
    }

    #[test]
    fn early_packets_are_parked_and_replayed_when_the_flow_appears() {
        let mut e = engine_with_child();
        let p = tcp_pkt(2 * S - 10, LOCAL, REMOTE, 1, b"x");
        let len = p.frame.len() as u64;
        e.handle_packet(p);
        assert_eq!(e.snapshot().stats.packets_parked, 1);
        e.apply(net(2 * S, 2, Proto::Tcp, NetOp::Connect, LOCAL, REMOTE, 0));
        let s = e.snapshot();
        assert_eq!(s.stats.packets_parked, 0);
        assert_eq!(s.flows[0].up.wire, len);
        // Frames nobody claims expire by event time.
        e.handle_packet(tcp_pkt(5 * S, "10.9.9.9:1", "10.8.8.8:2", 1, b"x"));
        e.expire_parked(5 * S + PACKET_PARK_NS - 1);
        assert_eq!(e.stats().packets_parked, 1);
        e.expire_parked(5 * S + PACKET_PARK_NS);
        assert_eq!(e.stats().packets_parked, 0);
        assert_eq!(e.stats().packets_expired, 1);
    }

    #[test]
    fn client_hello_split_over_two_segments_names_the_flow() {
        let mut e = engine_with_child();
        e.apply(net(2 * S, 2, Proto::Tcp, NetOp::Connect, LOCAL, REMOTE, 0));
        let hello = hello_bytes(Some("cdn.example.net"), false);
        let (a, b) = hello.split_at(hello.len() / 2);
        e.handle_packet(tcp_pkt(2 * S + 1, LOCAL, REMOTE, 1000, a));
        assert_eq!(e.snapshot().flows[0].name, NameHint::None);
        e.handle_packet(tcp_pkt(2 * S + 2, LOCAL, REMOTE, 1000 + a.len() as u32, b));
        let s = e.snapshot();
        assert_eq!(s.flows[0].name, NameHint::Sni("cdn.example.net".into()));
        assert_eq!(s.stats.sni_names, 1);
        // ECH keeps only the outer name and ranks below a process-scoped DNS name.
        e.apply(net(3 * S, 2, Proto::Tcp, NetOp::Connect, "10.0.0.2:51001", "1.2.3.4:443", 0));
        e.handle_packet(tcp_pkt(3 * S + 1, "10.0.0.2:51001", "1.2.3.4:443", 1, &hello_bytes(Some("cloudflare-ech.com"), true)));
        let s = e.snapshot();
        assert_eq!(s.flows[1].name, NameHint::Ech(Some("cloudflare-ech.com".into())));
        // Plain HTTP gives up at the first byte and never names anything.
        e.apply(net(4 * S, 2, Proto::Tcp, NetOp::Connect, "10.0.0.2:51002", "1.2.3.4:80", 0));
        e.handle_packet(tcp_pkt(4 * S + 1, "10.0.0.2:51002", "1.2.3.4:80", 1, b"GET / HTTP/1.1\r\n"));
        assert_eq!(e.snapshot().flows[2].name, NameHint::None);
    }

    #[test]
    fn wire_dns_answer_on_the_process_own_socket_names_its_flows() {
        let mut e = engine_with_child();
        // The child runs its own resolver over UDP (Chrome's async resolver does this).
        e.apply(net(2 * S, 2, Proto::Udp, NetOp::Send, "10.0.0.2:5353", "8.8.8.8:53", 40));
        e.handle_packet(udp_pkt(2 * S + 1, "8.8.8.8:53", "10.0.0.2:5353", &dns_answer_a("api.example.com", [93, 184, 216, 34])));
        e.apply(net(2 * S + 2, 2, Proto::Tcp, NetOp::Connect, LOCAL, REMOTE, 0));
        let s = e.snapshot();
        assert_eq!(
            s.flows[1].name,
            NameHint::Dns {
                name: "api.example.com".into(),
                scope: DnsScope::Process
            }
        );
        assert_eq!(s.stats.wire_dns, 1);
        // An answer to some other program's query is a machine-wide hint.
        e.handle_packet(udp_pkt(3 * S, "8.8.8.8:53", "10.0.0.2:40000", &dns_answer_a("other.example.org", [23, 1, 2, 3])));
        e.apply(net(3 * S + 1, 2, Proto::Tcp, NetOp::Connect, "10.0.0.2:51003", "23.1.2.3:443", 0));
        let s = e.snapshot();
        assert_eq!(
            s.flows[2].name,
            NameHint::Dns {
                name: "other.example.org".into(),
                scope: DnsScope::Machine
            }
        );
    }

    #[test]
    fn timeline_buckets_follow_socket_bytes() {
        let mut e = engine_with_child();
        e.apply(net(2 * S, 2, Proto::Tcp, NetOp::Send, LOCAL, REMOTE, 100));
        e.apply(net(2 * S + S / 2, 2, Proto::Tcp, NetOp::Recv, LOCAL, REMOTE, 50));
        e.apply(net(4 * S, 2, Proto::Tcp, NetOp::Send, LOCAL, REMOTE, 1));
        e.apply(net(4 * S, 2, Proto::Tcp, NetOp::Send, "127.0.0.1:1", "127.0.0.1:2", 999));
        let s = e.snapshot();
        assert_eq!(s.timeline.total.get(2), Bucket { up: 100, down: 50 });
        assert_eq!(s.timeline.total.get(3), Bucket::default());
        assert_eq!(s.timeline.total.get(4).up, 1, "loopback stays out of the timeline");
        let child = s.nodes.values().find(|n| n.name == "child.exe").unwrap();
        assert_eq!(s.timeline.per_process[&child.key].get(2).up, 100);
    }

    /// End to end without ETW: events and frames in, a pcapng file out. The file is left in
    /// the temp folder so it can be opened in Wireshark by hand.
    #[test]
    fn packet_dump_to_pcapng_end_to_end() {
        let mut e = engine_with_child();
        // A TLS flow named from its ClientHello, with one frame each way.
        e.apply(net(2 * S, 2, Proto::Tcp, NetOp::Connect, LOCAL, REMOTE, 0));
        let hello = hello_bytes(Some("cdn.example.net"), false);
        e.handle_packet(tcp_pkt(2 * S + 1, LOCAL, REMOTE, 1, &hello));
        e.handle_packet(tcp_pkt(2 * S + 2, REMOTE, LOCAL, 1, b"\x16\x03\x03\x00\x05hello"));
        // A DNS answer on the child's own UDP socket, which names a later flow.
        e.apply(net(3 * S, 2, Proto::Udp, NetOp::Send, "10.0.0.2:5353", "8.8.8.8:53", 40));
        e.handle_packet(udp_pkt(3 * S + 1, "8.8.8.8:53", "10.0.0.2:5353", &dns_answer_a("api.example.com", [93, 184, 216, 35])));
        e.apply(net(3 * S + 2, 2, Proto::Tcp, NetOp::Connect, "10.0.0.2:51001", "93.184.216.35:443", 0));
        e.handle_packet(tcp_pkt(3 * S + 3, "10.0.0.2:51001", "93.184.216.35:443", 1, b"GET / HTTP/1.1\r\n"));

        let dump = e.packet_dump();
        assert_eq!(dump.packets.len(), 4);
        assert_eq!(dump.flows.len(), 3);
        let sni = dump.flows.values().find(|a| a.name_source == "sni").unwrap();
        assert_eq!((sni.pid, sni.process.as_str(), sni.name.as_deref()), (2, "child.exe", Some("cdn.example.net")));
        let dns = dump.flows.values().find(|a| a.name_source == "dns").unwrap();
        assert_eq!(dns.name.as_deref(), Some("api.example.com"));

        let path = std::env::temp_dir().join("beacontap-e2e.pcapng");
        let mut w = std::io::BufWriter::new(std::fs::File::create(&path).unwrap());
        let mut names = HashMap::new();
        names.insert(1, "Test adapter (Virtual)".to_string());
        let summary = crate::export::pcapng::write(&mut w, &dump, "engine end-to-end test", &names).unwrap();
        drop(w);
        assert_eq!((summary.packets, summary.interfaces), (4, 1));
        assert_eq!(std::fs::metadata(&path).unwrap().len(), summary.bytes);
        // The text exports of the same session, for the same by-hand inspection.
        let snap = e.snapshot();
        let dir = std::env::temp_dir();
        std::fs::write(dir.join("beacontap-e2e-flows.csv"), crate::export::flows_csv(&snap)).unwrap();
        std::fs::write(dir.join("beacontap-e2e-destinations.csv"), crate::export::destinations_csv(&snap)).unwrap();
        std::fs::write(dir.join("beacontap-e2e.json"), crate::export::session_json(&snap, true, 4 * S).unwrap()).unwrap();

        // The headless runner writes the same set in one go.
        let out = dir.join(format!("beacontap-headless-test-{}", std::process::id()));
        std::fs::create_dir_all(&out).unwrap();
        let stem = crate::export::file_stem(snap.target.as_deref(), 4 * S);
        assert!(stem.starts_with("beacontap-root.exe"), "{stem}");
        let pcap = |d| crate::export::PcapngInput { dump: d, section_comment: "test", if_names: &names };
        let files = crate::export::write_session(&out, &stem, &snap, Some(pcap(&dump)), true, 4 * S).unwrap();
        let whats: Vec<&str> = files.iter().map(|w| w.what).collect();
        assert_eq!(whats, ["session", "connections", "destinations", "packets"]);
        for w in &files {
            assert_eq!(std::fs::metadata(&w.path).unwrap().len(), w.bytes, "{}", w.path.display());
            assert!(w.bytes > 0);
        }
        // No frames, no pcapng.
        let empty = PacketDump { packets: Vec::new(), ..dump.clone() };
        let files = crate::export::write_session(&out, "again", &snap, Some(pcap(&empty)), true, 4 * S).unwrap();
        assert_eq!(files.len(), 3);
        std::fs::remove_dir_all(&out).unwrap();
    }

    /// QUIC: the ClientHello inside the client's Initial packets names a UDP flow.
    #[cfg(feature = "quic-sni")]
    mod quic {
        use super::*;
        use crate::model::quic::testutil::{client_initial, crypto_frame};
        use crate::model::quic::{V1, V2};

        const DCID: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

        /// Handshake bytes of a ClientHello: the record header stripped.
        fn hs(sni: Option<&str>, ech: bool) -> Vec<u8> {
            hello_bytes(sni, ech)[5..].to_vec()
        }

        fn udp_flow(e: &mut Engine) {
            e.apply(net(2 * S, 2, Proto::Udp, NetOp::Send, LOCAL, REMOTE, 1200));
        }

        #[test]
        fn one_initial_names_the_flow() {
            let mut e = engine_with_child();
            udp_flow(&mut e);
            let dg = client_initial(V1, &DCID, 0, &crypto_frame(0, &hs(Some("quic.example.org"), false)), 1200);
            e.handle_packet(udp_pkt(2 * S + 1, LOCAL, REMOTE, &dg));
            let s = e.snapshot();
            assert_eq!(s.flows[0].name, NameHint::Quic("quic.example.org".into()));
            assert_eq!(s.flows[0].name.source_label(), "sni (quic)");
            assert_eq!(s.stats.quic_names, 1);
            assert_eq!(s.stats.sni_names, 0);
        }

        #[test]
        fn version_2_is_read_too() {
            let mut e = engine_with_child();
            udp_flow(&mut e);
            let dg = client_initial(V2, &DCID, 0, &crypto_frame(0, &hs(Some("v2.example.org"), false)), 1200);
            e.handle_packet(udp_pkt(2 * S + 1, LOCAL, REMOTE, &dg));
            assert_eq!(e.snapshot().flows[0].name, NameHint::Quic("v2.example.org".into()));
        }

        #[test]
        fn hello_split_over_two_datagrams_arriving_out_of_order() {
            let mut e = engine_with_child();
            udp_flow(&mut e);
            let full = hs(Some("big.example.org"), false);
            let cut = full.len() / 2;
            let second = client_initial(V1, &DCID, 1, &crypto_frame(cut as u64, &full[cut..]), 1200);
            let first = client_initial(V1, &DCID, 0, &crypto_frame(0, &full[..cut]), 1200);
            e.handle_packet(udp_pkt(2 * S + 1, LOCAL, REMOTE, &second));
            assert_eq!(e.snapshot().flows[0].name, NameHint::None);
            // A retransmit of the second half changes nothing.
            e.handle_packet(udp_pkt(2 * S + 2, LOCAL, REMOTE, &second));
            e.handle_packet(udp_pkt(2 * S + 3, LOCAL, REMOTE, &first));
            let s = e.snapshot();
            assert_eq!(s.flows[0].name, NameHint::Quic("big.example.org".into()));
            assert_eq!(s.stats.quic_names, 1);
        }

        #[test]
        fn ech_over_quic_shows_the_outer_name_only() {
            let mut e = engine_with_child();
            udp_flow(&mut e);
            let dg = client_initial(V1, &DCID, 0, &crypto_frame(0, &hs(Some("cloudflare-ech.com"), true)), 1200);
            e.handle_packet(udp_pkt(2 * S + 1, LOCAL, REMOTE, &dg));
            assert_eq!(e.snapshot().flows[0].name, NameHint::Ech(Some("cloudflare-ech.com".into())));
        }

        #[test]
        fn server_packets_and_non_quic_datagrams_are_left_alone() {
            let mut e = engine_with_child();
            udp_flow(&mut e);
            // Downstream Initial-looking bytes are never decrypted (server keys differ anyway).
            let dg = client_initial(V1, &DCID, 0, &crypto_frame(0, &hs(Some("down.example"), false)), 1200);
            e.handle_packet(udp_pkt(2 * S + 1, REMOTE, LOCAL, &dg));
            // A datagram that merely starts with a long-header-looking byte.
            e.handle_packet(udp_pkt(2 * S + 2, LOCAL, REMOTE, &[0xc3, 0x12, 0x34, 0x56, 0x78, 0, 0, 0, 0]));
            // Now a real Initial: the flow was marked done by the non-QUIC datagram, so it
            // stays unnamed. That is the trade: one look per flow, no per-packet cost later.
            e.handle_packet(udp_pkt(2 * S + 3, LOCAL, REMOTE, &dg));
            let s = e.snapshot();
            assert_eq!(s.flows[0].name, NameHint::None);
            assert_eq!(s.stats.quic_names, 0);
            assert_eq!(s.stats.packets_matched, 3);
        }

        #[test]
        fn quic_name_beats_dns_and_is_in_the_pcapng_comment() {
            let mut e = engine_with_child();
            e.apply(dns(S + 1, 2, "cdn.example", &["93.184.216.34"]));
            udp_flow(&mut e);
            assert_eq!(e.snapshot().flows[0].name.source_label(), "dns");
            let dg = client_initial(V1, &DCID, 0, &crypto_frame(0, &hs(Some("real.example"), false)), 1200);
            e.handle_packet(udp_pkt(2 * S + 1, LOCAL, REMOTE, &dg));
            let dump = e.packet_dump();
            let a = dump.flows.values().next().unwrap();
            assert_eq!(a.name_source, "sni (quic)");
            assert_eq!(
                crate::export::pcapng::comment(Some(a), FlowDir::Up, 0, false),
                "pid=2 proc=child.exe sni=real.example dir=up flow=0"
            );
        }
    }

    #[test]
    fn same_name_process_from_an_untracked_parent_is_adopted_only_when_asked() {
        // Target pid 1 "app.exe" (engine_with_child names the root; check the helper's names).
        let mut e = engine_with_child();
        let root_name = e.snapshot().nodes.values().find(|n| n.root).unwrap().name.clone();
        // pid 50: a service nobody tracks; pid 51: a same-name process started by it.
        e.apply(start(2 * S, 50, 0, "C:\\Windows\\svchost.exe", None));
        e.apply(start(2 * S + 1, 51, 50, &format!("C:\\elsewhere\\{root_name}"), None));
        let s = e.snapshot();
        assert_eq!(s.roots.len(), 1, "off by default");
        assert!(!s.nodes.contains_key(&ProcessKey { pid: 51, start: 2 * S + 1 }));

        e.command(Command::FollowSameName(true));
        e.apply(start(2 * S + 2, 52, 50, &format!("C:\\elsewhere\\{}", root_name.to_uppercase()), None));
        e.apply(start(2 * S + 3, 53, 52, "C:\\elsewhere\\helper.exe", None));
        e.apply(net(2 * S + 4, 53, Proto::Tcp, NetOp::Connect, LOCAL, REMOTE, 0));
        let s = e.snapshot();
        assert_eq!(s.roots.len(), 2);
        let adopted = &s.nodes[&ProcessKey { pid: 52, start: 2 * S + 2 }];
        assert!(adopted.root && adopted.tracked && adopted.parent.is_none());
        // Its own children follow it the normal way, flows and all.
        assert!(s.nodes[&ProcessKey { pid: 53, start: 2 * S + 3 }].tracked);
        assert_eq!(s.flows.len(), 1);
        assert_eq!(s.stats.processes_adopted, 1);
        // Unrelated names are still ignored.
        e.apply(start(2 * S + 5, 54, 50, "C:\\elsewhere\\other.exe", None));
        assert_eq!(e.snapshot().roots.len(), 2);
    }

    // ---- shared addresses, retargeting, pauses -------------------------------------------

    #[test]
    fn both_ends_of_a_loopback_connection_are_separate_flows() {
        let mut e = engine_with_child();
        e.apply(start(S, 3, 1, "server.exe", None));
        let (a, b) = ("127.0.0.1:50000", "127.0.0.1:8080");
        e.apply(net(2 * S, 2, Proto::Tcp, NetOp::Connect, a, b, 0));
        e.apply(net(2 * S + 1, 3, Proto::Tcp, NetOp::Accept, b, a, 0));
        e.apply(net(2 * S + 2, 2, Proto::Tcp, NetOp::Send, a, b, 100));
        e.apply(net(2 * S + 3, 3, Proto::Tcp, NetOp::Recv, b, a, 100));
        let s = e.snapshot();
        assert_eq!(s.flows.len(), 2);
        assert_eq!((s.flows[0].owner.pid, s.flows[0].up.bytes, s.flows[0].down.bytes), (2, 100, 0));
        assert_eq!((s.flows[1].owner.pid, s.flows[1].up.bytes, s.flows[1].down.bytes), (3, 0, 100));
        assert!(!s.flows[0].inbound && s.flows[1].inbound);
        assert_eq!(s.stats.direction_swapped, 0);
    }

    #[test]
    fn processes_sharing_a_multicast_port_keep_their_own_bytes() {
        let mut e = engine_with_child();
        e.apply(start(S, 3, 1, "other.exe", None));
        let (a, b) = ("10.0.0.2:5353", "224.0.0.251:5353");
        for i in 0..3 {
            e.apply(net(2 * S + i, 2, Proto::Udp, NetOp::Send, a, b, 10));
            e.apply(net(2 * S + i, 3, Proto::Udp, NetOp::Send, a, b, 1000));
        }
        let s = e.snapshot();
        assert_eq!(s.flows.len(), 2, "taking turns does not make new flows");
        let up = |name: &str| s.nodes.values().find(|n| n.name == name).unwrap().totals.bytes_up;
        assert_eq!((up("child.exe"), up("other.exe")), (30, 3000));
    }

    #[test]
    fn a_second_launch_still_knows_the_other_programs() {
        let mut e = engine_with_child();
        e.apply(start(S, 999, 4, "busy.exe", None));
        e.command(Command::Launch {
            pid: 50,
            create_time: 5 * S,
            name: "b.exe".into(),
            image_path: None,
            cmdline: None,
        });
        e.apply(net(6 * S, 999, Proto::Tcp, NetOp::Send, LOCAL, REMOTE, 10));
        e.apply(net(6 * S, 2, Proto::Tcp, NetOp::Send, LOCAL, REMOTE, 10));
        e.expire_parked(60 * S);
        assert_eq!(e.stats().unattributed, 0);
        assert_eq!(e.stats().ignored_untracked, 2, "the old target is just another program now");
        let s = e.snapshot();
        assert_eq!((s.nodes.len(), s.roots.len(), s.flows.len()), (1, 1, 0));
    }

    #[test]
    fn untracked_processes_are_forgotten_when_they_exit() {
        let mut e = engine_with_child();
        for pid in 100..200 {
            e.apply(start(2 * S, pid, 4, "shortlived.exe", None));
            e.apply(end(3 * S, pid));
        }
        assert_eq!(e.snapshot().stats.processes_known, 2);
        // Their last events are still told apart from those of an unknown process.
        e.apply(net(3 * S + 1, 150, Proto::Tcp, NetOp::Send, LOCAL, REMOTE, 1));
        assert_eq!((e.stats().ignored_untracked, e.stats().parked), (1, 0));
    }

    fn open(pid: u32, local: &str, remote: &str, inbound: bool) -> OpenConnection {
        OpenConnection {
            pid,
            local: sa(local),
            remote: sa(remote),
            inbound,
        }
    }

    #[test]
    fn attach_lists_connections_that_are_already_open() {
        let mut e = Engine::new();
        e.command(Command::Attach {
            root_pid: 600,
            processes: vec![snap(600, 4, "target.exe", 20 * S), snap(700, 4, "other.exe", 20 * S)],
            connections: vec![
                open(600, LOCAL, REMOTE, false),
                open(600, "[::ffff:10.0.0.2]:8080", "[::ffff:10.0.0.9]:40000", true),
                open(700, "10.0.0.2:1", "10.0.0.3:2", false),
            ],
        });
        let s = e.snapshot();
        assert_eq!(s.flows.len(), 2, "the other program's connection is not ours");
        assert!(s.flows.iter().all(|f| f.pre_existing && f.state == FlowState::Established));
        assert!(!s.flows[0].inbound && s.flows[1].inbound);
        assert_eq!(s.flows[1].key.local, sa("10.0.0.2:8080"));
        // Its next bytes land on it, and it closes like any other.
        let later = now();
        e.apply(net(later, 600, Proto::Tcp, NetOp::Send, LOCAL, REMOTE, 5));
        e.apply(net(later, 600, Proto::Tcp, NetOp::Disconnect, LOCAL, REMOTE, 0));
        // One whose Connect was still in the pipe when the table was read is not old at all.
        e.apply(net(later, 600, Proto::Tcp, NetOp::Accept, "10.0.0.2:8080", "10.0.0.9:40000", 0));
        let s = e.snapshot();
        assert_eq!(s.flows.len(), 2);
        assert_eq!((s.flows[0].up.bytes, s.flows[0].state), (5, FlowState::Closed));
        assert!(s.flows[0].pre_existing && !s.flows[1].pre_existing);
    }

    #[test]
    fn resuming_catches_up_with_what_happened_during_the_pause() {
        let mut e = Engine::new();
        let (kept, dropped) = ("10.0.0.2:1000", "10.0.0.2:1001");
        e.command(Command::Attach {
            root_pid: 600,
            processes: vec![
                snap(600, 4, "target.exe", 20 * S),
                snap(610, 600, "gone.exe", 21 * S),
                snap(620, 600, "reused.exe", 22 * S),
            ],
            connections: vec![open(600, kept, REMOTE, false), open(600, dropped, REMOTE, false)],
        });
        e.apply(net(30 * S, 600, Proto::Tcp, NetOp::Send, kept, REMOTE, 7));
        // While nobody listened: 610 exited, 620 exited and its PID went to someone else, 630
        // was started, one connection closed and another opened.
        e.command(Command::Resync {
            processes: vec![
                snap(600, 4, "target.exe", 20 * S),
                snap(620, 4, "stranger.exe", 90 * S),
                snap(630, 600, "new.exe", 91 * S),
            ],
            connections: Some(vec![
                open(600, kept, REMOTE, false),
                open(630, "10.0.0.2:1002", REMOTE, false),
            ]),
        });
        let s = e.snapshot();
        let live = |name: &str| s.nodes.values().find(|n| n.name == name).map(|n| n.is_live());
        assert_eq!(live("target.exe"), Some(true));
        assert_eq!(live("gone.exe"), Some(false));
        assert_eq!(live("reused.exe"), Some(false));
        assert_eq!(live("stranger.exe"), None);
        assert_eq!(live("new.exe"), Some(true));
        assert_eq!(s.target.as_deref(), Some("target.exe (600)"));
        let states: Vec<(u32, FlowState)> = s.flows.iter().map(|f| (f.owner.pid, f.state)).collect();
        assert_eq!(
            states,
            [
                (600, FlowState::Established),
                (600, FlowState::Closed),
                (630, FlowState::Established)
            ]
        );
        assert_eq!(s.flows[0].up.bytes, 7, "what was counted before the pause stays");

        // Without a connection table nothing is assumed about the connections.
        e.command(Command::Resync {
            processes: vec![snap(600, 4, "target.exe", 20 * S), snap(630, 600, "new.exe", 91 * S)],
            connections: None,
        });
        assert_eq!(e.snapshot().stats.flows_open, 2);
    }

    #[test]
    fn exported_frames_are_in_capture_order() {
        let mut e = engine_with_child();
        let (l2, r2) = ("10.0.0.2:51001", "93.184.216.35:443");
        e.apply(net(2 * S, 2, Proto::Tcp, NetOp::Connect, LOCAL, REMOTE, 0));
        e.handle_packet(tcp_pkt(2 * S + 10, l2, r2, 1, b"parked"));
        e.handle_packet(tcp_pkt(2 * S + 20, LOCAL, REMOTE, 1, b"matched at once"));
        e.apply(net(2 * S + 5, 2, Proto::Tcp, NetOp::Connect, l2, r2, 0));
        let ts: Vec<i64> = e.packet_dump().packets.iter().map(|p| p.ts).collect();
        assert_eq!(ts, [2 * S + 10, 2 * S + 20]);
    }

    #[test]
    fn another_programs_download_does_not_push_out_our_handshake() {
        let mut e = engine_with_child();
        e.apply(start(S, 999, 4, "downloader.exe", None));
        let (dl, cdn) = ("10.0.0.2:60000", "5.6.7.8:443");
        let body = vec![0u8; 1400];
        e.handle_packet(tcp_pkt(2 * S, cdn, dl, 1, &body));
        assert_eq!(e.stats().packets_parked, 1);
        e.apply(net(2 * S, 999, Proto::Tcp, NetOp::Recv, dl, cdn, 1400));
        assert_eq!(e.stats().packets_parked, 0, "known to be someone else's: let go at once");
        // Our hello waits for its Connect event while far more than the parking lot goes by.
        e.handle_packet(tcp_pkt(3 * S, LOCAL, REMOTE, 1, &hello_bytes(Some("ours.example"), false)));
        for i in 0..(2 * PACKET_PARK_MAX_BYTES / 1400) as i64 {
            e.handle_packet(tcp_pkt(3 * S + i, cdn, dl, 1, &body));
        }
        e.apply(net(3 * S, 2, Proto::Tcp, NetOp::Connect, LOCAL, REMOTE, 0));
        assert_eq!(e.snapshot().flows[0].name, NameHint::Sni("ours.example".into()));
    }

    #[test]
    fn addresses_another_program_used_can_become_ours() {
        let mut e = engine_with_child();
        e.apply(start(S, 999, 4, "other.exe", None));
        e.handle_packet(tcp_pkt(2 * S, "10.0.0.2:9", "10.0.0.3:9", 1, b"packet layer is on"));
        let hello = hello_bytes(Some("ours.example"), false);
        // Closed by the other program, then opened by us.
        e.apply(net(2 * S, 999, Proto::Tcp, NetOp::Send, LOCAL, REMOTE, 1));
        e.apply(net(2 * S + 1, 999, Proto::Tcp, NetOp::Disconnect, LOCAL, REMOTE, 0));
        e.handle_packet(tcp_pkt(2 * S + 2, LOCAL, REMOTE, 1, &hello));
        assert_eq!(e.stats().packets_parked, 2);
        // Not seen closing, but silent for long enough.
        let other = "10.0.0.2:51009";
        e.apply(net(2 * S, 999, Proto::Tcp, NetOp::Send, other, REMOTE, 1));
        e.handle_packet(tcp_pkt(3 * S, other, REMOTE, 1, &hello));
        assert_eq!(e.stats().packets_foreign, 1);
        e.handle_packet(tcp_pkt(2 * S + FOREIGN_TTL_NS, other, REMOTE, 1, &hello));
        assert_eq!(e.stats().packets_parked, 3);
    }

    #[test]
    fn a_dummy_ech_extension_does_not_hide_the_name() {
        // What Chromium and Firefox send to every site, and what DNS guesses in the meantime.
        let mut e = engine_with_child();
        e.apply(dns(S, 777, "someone-elses-lookup.example", &["93.184.216.34"]));
        e.apply(net(2 * S, 2, Proto::Tcp, NetOp::Connect, LOCAL, REMOTE, 0));
        assert_eq!(e.snapshot().flows[0].name.name(), Some("someone-elses-lookup.example"));
        e.handle_packet(tcp_pkt(2 * S + 1, LOCAL, REMOTE, 1, &hello_bytes(Some("shop.example"), true)));
        assert_eq!(e.snapshot().flows[0].name, NameHint::Sni("shop.example".into()));
    }

    #[test]
    fn a_known_ech_front_never_replaces_a_dns_name() {
        let mut e = engine_with_child();
        let front = hello_bytes(Some("cloudflare-ech.com"), true);
        e.apply(net(2 * S, 2, Proto::Tcp, NetOp::Connect, LOCAL, REMOTE, 0));
        e.handle_packet(tcp_pkt(2 * S + 1, LOCAL, REMOTE, 1, &front));
        assert_eq!(e.snapshot().flows[0].name, NameHint::Ech(Some("cloudflare-ech.com".into())));
        e.apply(dns(3 * S, 2, "hidden.example", &["93.184.216.34"]));
        assert_eq!(e.snapshot().flows[0].name.name(), Some("hidden.example"));
    }
}
