//! Neighbors, their state machine and DR election (`neighbor.c`).

use crate::config::IfaceType;
use crate::dbdes::Dbdes;
use crate::iface::{IfaceEvent, IfaceId, IfaceState};
use crate::lsa::LsaHeader;
use crate::lsdb::{LsaId, LsaKey, LsdbCursor};
use crate::proto::OspfProto;
use crate::*;
use bird_core::arena::Id;
use bird_core::bfd::{BfdOptions, BfdRequest, BfdRequestId, BfdStatus};
use bird_core::sys::random::random_u32;
use hashbrown::hash_map::{Entry, HashMap};
use std::collections::VecDeque;
use std::hash::Hash;
use std::ops::RangeInclusive;

pub type NeighId = Id<OspfNeighbor>;

/// `NEIGHBOR_*`, the order matters.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[repr(u8)]
pub enum NeighState {
    Down = 0,
    /// Never used, neighbors on non-broadcast networks are discovered in the same
    /// way as others.
    #[allow(dead_code)]
    Attempt = 1,
    Init = 2,
    TwoWay = 3,
    ExStart = 4,
    Exchange = 5,
    Loading = 6,
    Full = 7,
}
impl NeighState {
    pub fn name(self) -> &'static str {
        ["Down", "Attempt", "Init", "2-Way", "ExStart", "Exchange", "Loading", "Full"][self as usize]
    }
    /// Partial adjacency, during which the database is being synchronized.
    fn is_partial(self) -> bool {
        matches!(self, NeighState::Exchange | NeighState::Loading)
    }
}

/// `INM_*`
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NeighEvent {
    HelloReceived,
    TwoWayReceived,
    NegotiationDone,
    ExchangeDone,
    BadLsReq,
    LoadingDone,
    /// Review whether there should be an adjacency.
    AdjOk,
    SeqNumberMismatch,
    OneWayReceived,
    KillNbr,
    InactivityTimer,
}

/// LSAs in the order of insertion.
pub struct LsaList<K> {
    items: HashMap<K, (u64, LsaHeader)>,
    /// Positions grow. An item which was removed has another position in `items`, or
    /// none. The first one is always valid.
    order: VecDeque<(u64, K)>,
    last: u64,
}
impl<K> Default for LsaList<K> {
    fn default() -> Self {
        LsaList { items: HashMap::new(), order: VecDeque::new(), last: 0 }
    }
}
impl<K: Copy + Eq + Hash> LsaList<K> {
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
    pub fn get(&self, k: K) -> Option<&LsaHeader> {
        self.items.get(&k).map(|(_, lsa)| lsa)
    }
    /// Add an LSA, or replace its header without moving it. Returns whether it is
    /// a new one.
    pub fn insert(&mut self, k: K, lsa: LsaHeader) -> bool {
        match self.items.entry(k) {
            Entry::Occupied(mut e) => {
                e.get_mut().1 = lsa;
                false
            }
            Entry::Vacant(e) => {
                self.last += 1;
                e.insert((self.last, lsa));
                self.order.push_back((self.last, k));
                true
            }
        }
    }
    /// Returns the position of the removed LSA.
    pub fn remove(&mut self, k: K) -> Option<u64> {
        let (position, _) = self.items.remove(&k)?;
        if self.items.is_empty() && self.items.capacity() > 64 {
            // Release memory after an exchange of a large database.
            *self = LsaList { last: self.last, ..LsaList::default() };
        }
        let items = &self.items;
        let is_valid = |(position, k): &(u64, K)| items.get(k).is_some_and(|x| x.0 == *position);
        while self.order.front().is_some_and(|x| !is_valid(x)) {
            self.order.pop_front();
        }
        if self.order.len() > 2 * items.len() + 16 {
            self.order.retain(is_valid);
        }
        Some(position)
    }
    pub fn iter(&self) -> impl Iterator<Item = (u64, K, &LsaHeader)> {
        self.order.iter().filter_map(|x| self.item(x))
    }
    fn item(&self, (position, k): &(u64, K)) -> Option<(u64, K, &LsaHeader)> {
        let (current, lsa) = self.items.get(k)?;
        (current == position).then_some((*position, *k, lsa))
    }
    /// Position of the first LSA. Positions grow.
    pub fn first(&self) -> Option<u64> {
        self.order.front().map(|x| x.0)
    }
    /// LSAs with their positions in a range.
    pub fn range(&self, range: RangeInclusive<u64>) -> impl Iterator<Item = (u64, K)> + '_ {
        let first = self.order.partition_point(|x| x.0 < *range.start());
        let part = self.order.iter().skip(first).take_while(move |x| x.0 <= *range.end());
        part.filter_map(|x| self.item(x)).map(|(position, k, _)| (position, k))
    }
    pub fn last(&self) -> Option<u64> {
        self.order.iter().rev().find_map(|x| self.item(x)).map(|x| x.0)
    }
}

/// Progress of a retransmission. LSAs are sent in the order of their positions, new
/// ones when the neighbor acknowledges the previous ones.
#[derive(Clone, Copy, Default, Debug)]
pub struct Resend {
    /// Position of the last LSA sent, and of the last one to be sent.
    pub sent: u64,
    pub end: u64,
    /// Number of LSAs sent and not acknowledged, and its limit.
    pub pending: usize,
    pub window: usize,
}

/// `struct ospf_neighbor`
pub struct OspfNeighbor {
    pub ifa: IfaceId,
    pub state: NeighState,
    /// Router ID.
    pub rid: u32,
    pub ip: IpAddr,
    pub priority: u8,
    pub options: u32,
    /// What the neighbor says about the designated router and its backup:
    /// addresses in OSPFv2, router IDs in OSPFv3.
    pub dr: u32,
    pub bdr: u32,
    /// Its interface identifier in OSPFv3.
    pub iface_id: u32,
    /// We help the neighbor to restart gracefully.
    pub gr_active: bool,
    /// Time since when we do.
    pub gr_since: Btime,
    /// It has our router-LSA from the time before our restart.
    pub got_my_rt_lsa: bool,

    /// Exchange of the database: sequence number and flags of the last packet sent.
    pub dds: u32,
    pub myimms: u8,
    /// The same for the last packet received.
    pub ddr: u32,
    pub imms: u8,
    /// Position in our database.
    pub db_cursor: LsdbCursor,
    /// Last packet sent, for retransmission.
    pub last_dbdes: Option<Dbdes>,
    /// LSAs to be requested. Those up to the position `requested` are in the last
    /// request.
    pub requests: LsaList<LsaKey>,
    pub requested: u64,
    /// LSAs waiting for an acknowledgement, each of them counted in `ret_count`.
    pub rxmt: LsaList<LsaId>,
    pub resend: Resend,
    /// Content of these topology LSAs differs from what the neighbor had before.
    pub rxmt_changed: hashbrown::HashSet<LsaId>,
    /// Headers of LSAs to be acknowledged after some time, in network byte order.
    pub delayed_acks: Vec<[u8; LsaHeader::LEN]>,

    /// The highest cryptographic sequence number received, for each type of packets
    /// in OSPFv3.
    pub csn: [Option<u64>; 5],

    pub inact_timer: TimerId,
    pub dbdes_timer: TimerId,
    pub lsrq_timer: TimerId,
    pub lsrt_timer: TimerId,
    pub ackd_timer: TimerId,
    /// End of the grace period.
    pub gr_timer: Option<TimerId>,
    pub bfd: Option<BfdRequestId>,
}

impl OspfNeighbor {
    /// Fully adjacent for the purposes of LSAs and routes. That includes a
    /// neighbor which restarts gracefully, whatever its state is (RFC 3623 3.2).
    pub fn is_adjacent(&self) -> bool {
        self.state == NeighState::Full || self.gr_active
    }
    /// Identification used in the fields `dr` and `bdr`.
    pub fn election_id(&self, ospf2: bool) -> u32 {
        if ospf2 {
            self.ip.to_ip4().0
        } else {
            self.rid
        }
    }
}

impl OspfProto {
    /// Neighbors of an interface in the order of discovery.
    pub fn neighbors_of(&self, ifa: IfaceId) -> impl DoubleEndedIterator<Item = &OspfNeighbor> {
        self.ifaces[ifa].neighbors.iter().map(|n| &self.neighbors[*n])
    }
    /// `find_neigh`
    pub fn find_neigh(&self, ifa: IfaceId, rid: u32) -> Option<NeighId> {
        self.ifaces[ifa].neighbors.iter().copied().find(|n| self.neighbors[*n].rid == rid)
    }
    /// `find_neigh_by_ip`
    pub fn find_neigh_by_ip(&self, ifa: IfaceId, ip: IpAddr) -> Option<NeighId> {
        self.ifaces[ifa].neighbors.iter().copied().find(|n| self.neighbors[*n].ip == ip)
    }
    /// Router ID and interface for messages.
    pub fn neigh_name(&self, n: NeighId) -> (RouterId, &str) {
        let x = &self.neighbors[n];
        (RouterId(x.rid), &self.ifaces[x.ifa].name)
    }
}

/// Life cycle.
impl OspfProto {
    /// `ospf_neighbor_new`
    pub fn neighbor_new(&mut self, core: &mut Core, ifa: IfaceId, rid: u32, ip: IpAddr) -> NeighId {
        let id = self.id;
        let rxmtint = Btime::secs(self.ifaces[ifa].rxmtint as i64);
        let zero = Btime::ZERO;
        let n = self.neighbors.insert_with(|n| {
            let mut timer = |recurrent, hook: fn(&mut OspfProto, &mut Core, NeighId)| {
                let hook = proto_hook(id, move |p: &mut OspfProto, core| {
                    if p.neighbors.contains(n) {
                        hook(p, core, n)
                    }
                });
                core.timer_new(Owner::Proto(id), recurrent, zero, hook)
            };
            OspfNeighbor {
                ifa,
                state: NeighState::Down,
                rid,
                ip,
                priority: 0,
                options: 0,
                dr: 0,
                bdr: 0,
                iface_id: 0,
                gr_active: false,
                gr_since: Btime::ZERO,
                got_my_rt_lsa: false,
                dds: 0,
                myimms: 0,
                ddr: 0,
                imms: 0,
                db_cursor: LsdbCursor::default(),
                last_dbdes: None,
                requests: LsaList::default(),
                requested: 0,
                rxmt: LsaList::default(),
                resend: Resend::default(),
                rxmt_changed: Default::default(),
                delayed_acks: vec![],
                csn: [None; 5],
                inact_timer: timer(zero, OspfProto::inactivity_expired),
                dbdes_timer: timer(rxmtint, OspfProto::dbdes_expired),
                lsrq_timer: timer(rxmtint, OspfProto::lsrq_expired),
                lsrt_timer: timer(rxmtint, OspfProto::lsrt_expired),
                ackd_timer: timer(rxmtint / 2, OspfProto::send_delayed_acks),
                gr_timer: None,
                bfd: None,
            }
        });
        self.ifaces[ifa].neighbors.push(n);
        n
    }

    /// Remove a neighbor in the state Down (`ospf_neigh_down`).
    pub fn neighbor_remove(&mut self, core: &mut Core, n: NeighId) {
        self.release_rxmt(n);
        let Some(x) = self.neighbors.remove(n) else { return };
        for t in [x.inact_timer, x.dbdes_timer, x.lsrq_timer, x.lsrt_timer, x.ackd_timer] {
            core.timer_free(t);
        }
        if let Some(t) = x.gr_timer {
            core.timer_free(t);
        }
        if let Some(b) = x.bfd {
            core.bfd_release(b);
        }
        let i = &mut self.ifaces[x.ifa];
        i.neighbors.retain(|y| *y != n);
        if let Some(nb) = i.nbma.iter_mut().find(|nb| nb.ip == x.ip) {
            nb.found = false;
        }
        let rid = RouterId(x.rid);
        ptrace!(self, core, D_EVENTS, "Neighbor {rid} on {} removed", self.ifaces[x.ifa].name);
    }

    fn release_rxmt(&mut self, n: NeighId) {
        let x = &mut self.neighbors[n];
        x.rxmt_changed.clear();
        x.resend = Resend::default();
        for (_, en, _) in std::mem::take(&mut x.rxmt).iter() {
            self.lsa_release(en);
        }
    }
    /// One reference in `ret_count` is over.
    pub fn lsa_release(&mut self, en: LsaId) {
        if self.lsdb.get(en).is_some() {
            let count = &mut self.lsdb[en].ret_count;
            *count = count.saturating_sub(1);
        }
    }

    /// Forget all about the exchange of LSAs (`reset_lists`). The position in the
    /// database is set when the state Exchange is entered.
    fn reset_lists(&mut self, core: &mut Core, n: NeighId) {
        self.release_rxmt(n);
        let x = &mut self.neighbors[n];
        x.requests = LsaList::default();
        x.requested = 0;
        x.delayed_acks.clear();
        for t in [x.dbdes_timer, x.lsrq_timer, x.lsrt_timer, x.ackd_timer] {
            core.timer_stop(t);
        }
    }

    /// Apply a new retransmission interval of the interface.
    pub fn neigh_change_rxmtint(&mut self, core: &mut Core, n: NeighId) {
        let x = &self.neighbors[n];
        let rxmtint = Btime::secs(self.ifaces[x.ifa].rxmtint as i64);
        let timers = [
            (x.dbdes_timer, rxmtint),
            (x.lsrq_timer, rxmtint),
            (x.lsrt_timer, rxmtint),
            (x.ackd_timer, rxmtint / 2),
        ];
        for (t, period) in timers {
            core.timer_set_recurrent(t, period);
            // The slave uses the timer to postpone freeing of its last packet.
            let is_other = t == x.dbdes_timer && x.state > NeighState::Exchange;
            if core.timer_active(t) && !is_other && core.timer_remains(t) > period {
                core.timer_start(t, period);
            }
        }
    }
}

/// State machine.
impl OspfProto {
    /// `ospf_neigh_chstate`
    fn neigh_chstate(&mut self, core: &mut Core, n: NeighId, state: NeighState) {
        let x = &mut self.neighbors[n];
        let old = x.state;
        if state == old {
            return;
        }
        let ifa = x.ifa;
        let was_adjacent = x.is_adjacent();
        x.state = state;
        let is_adjacent = x.is_adjacent();
        let is_restarting = x.gr_active;
        let (rid, name) = self.neigh_name(n);
        let (from, to) = (old.name(), state.name());
        ptrace!(self, core, D_EVENTS, "Neighbor {rid} on {name} changed state from {from} to {to}");

        self.padj = self.padj + state.is_partial() as u32 - old.is_partial() as u32;
        if is_adjacent != was_adjacent {
            let fadj = &mut self.ifaces[ifa].fadj;
            *fadj = if is_adjacent { *fadj + 1 } else { fadj.saturating_sub(1) };
            // RFC 2328 12.4 Event 4 - neighbor enters/leaves Full state
            self.notify_adjacency(ifa);
        }

        if state == NeighState::ExStart {
            let rxmtint = Btime::secs(self.ifaces[ifa].rxmtint as i64);
            let x = &mut self.neighbors[n];
            // First time adjacency attempt
            if old < NeighState::ExStart {
                x.dds = random_u32();
            }
            x.dds = x.dds.wrapping_add(1);
            x.myimms = dbdes::IMMS;
            x.got_my_rt_lsa = false;
            core.timer_start(x.dbdes_timer, Btime::ZERO);
            core.timer_start(x.ackd_timer, rxmtint / 2);
        }
        if state > NeighState::ExStart {
            self.neighbors[n].myimms &= !dbdes::I;
        }
        if state == NeighState::Full && !is_restarting {
            let rid = self.neighbors[n].rid;
            self.adjacency_recovered(core, ifa, rid);
        }

        // Generate NeighborChange event if needed, see RFC 2328 9.2
        let is_twoway = |s| s >= NeighState::TwoWay;
        if is_twoway(state) != is_twoway(old) && !is_restarting {
            self.iface_sm(core, ifa, IfaceEvent::NeighborChange);
        }
    }

    /// LSAs which depend on adjacencies on an interface have to be updated.
    pub fn notify_adjacency(&mut self, ifa: IfaceId) {
        let i = &self.ifaces[ifa];
        let (oa, voa) = (i.oa, i.is_vlink().then_some(i.voa));
        self.notify_rt_lsa(oa);
        self.notify_net_lsa(ifa);
        // RFC 2328 12.4 Event 8 - vlink state change
        if let Some(voa) = voa {
            self.notify_rt_lsa(voa);
        }
    }

    /// Neighbor state machine as described in 10.3 of RFC 2328
    /// (`ospf_neigh_sm`). The neighbor may be removed by events `KillNbr` and
    /// `InactivityTimer`.
    ///
    /// The only difference is that the state Attempt is not used. We discover
    /// neighbors on nonbroadcast networks in the same way as on broadcast networks,
    /// just by hello packets sent to configured addresses.
    pub fn neigh_sm(&mut self, core: &mut Core, n: NeighId, event: NeighEvent) {
        use NeighEvent as E;
        use NeighState as S;
        let Some(x) = self.neighbors.get(n) else { return };
        let state = x.state;
        let is_failure =
            matches!(event, E::InactivityTimer | E::OneWayReceived | E::SeqNumberMismatch | E::BadLsReq);
        if is_failure && state == S::Full && !x.gr_active {
            let (ifa, rid) = (x.ifa, x.rid);
            self.adjacency_failed(core, ifa, rid);
        }
        let x = &self.neighbors[n];
        match event {
            E::HelloReceived => {
                if state < S::Init {
                    self.neigh_chstate(core, n, S::Init);
                }
                let x = &self.neighbors[n];
                let deadint = Btime::secs(self.ifaces[x.ifa].deadint as i64);
                core.timer_start(x.inact_timer, deadint);
            }
            E::TwoWayReceived => {
                if state < S::TwoWay {
                    self.neigh_chstate(core, n, S::TwoWay);
                }
                self.neigh_start_adjacency(core, n);
            }
            E::NegotiationDone => {
                self.neigh_chstate(core, n, S::Exchange);
                self.neighbors[n].db_cursor = LsdbCursor::default();
                // Add MaxAge LSA entries to retransmission list
                self.add_flushed_to_rxmt(core, n);
            }
            E::ExchangeDone => {
                let is_loaded = x.requests.is_empty();
                self.neigh_chstate(core, n, if is_loaded { S::Full } else { S::Loading });
            }
            E::LoadingDone => self.neigh_chstate(core, n, S::Full),
            E::AdjOk => {
                if state >= S::ExStart && !self.can_do_adj(n) {
                    self.reset_lists(core, n);
                    self.neigh_chstate(core, n, S::TwoWay);
                } else {
                    self.neigh_start_adjacency(core, n);
                }
            }
            E::SeqNumberMismatch | E::BadLsReq => {
                if state >= S::Exchange {
                    self.reset_lists(core, n);
                    self.neigh_chstate(core, n, S::ExStart);
                }
            }
            // Just down the neighbor which restarts, but do not remove it.
            E::InactivityTimer if x.gr_active => {
                self.reset_lists(core, n);
                self.neigh_chstate(core, n, S::Down);
            }
            E::KillNbr | E::InactivityTimer => {
                if x.gr_active {
                    self.neigh_end_restart(core, n);
                }
                self.neigh_chstate(core, n, S::Down);
                self.neighbor_remove(core, n);
            }
            E::OneWayReceived => {
                self.reset_lists(core, n);
                self.neigh_chstate(core, n, S::Init);
            }
        }
    }

    /// Continue from the state 2-Way when it is possible.
    fn neigh_start_adjacency(&mut self, core: &mut Core, n: NeighId) {
        let x = &self.neighbors[n];
        let (ifa, rid) = (x.ifa, x.rid);
        let is_possible = x.state == NeighState::TwoWay && self.can_do_adj(n);
        if is_possible && !self.is_adjacency_damped(core, ifa, rid) {
            self.neigh_chstate(core, n, NeighState::ExStart);
        }
    }

    /// Whether there should be an adjacency (RFC 2328 10.4).
    fn can_do_adj(&self, n: NeighId) -> bool {
        let x = &self.neighbors[n];
        let i = &self.ifaces[x.ifa];
        if !i.is_multiaccess() {
            return true;
        }
        let is_twoway = x.state >= NeighState::TwoWay;
        match i.state {
            IfaceState::Down | IfaceState::Loop | IfaceState::Waiting => false,
            IfaceState::DrOther => is_twoway && (x.rid == i.drid || x.rid == i.bdrid),
            IfaceState::Ptp | IfaceState::Backup | IfaceState::Dr => is_twoway,
        }
    }
}

/// Timers and BFD.
impl OspfProto {
    fn inactivity_expired(&mut self, core: &mut Core, n: NeighId) {
        let (rid, name) = self.neigh_name(n);
        ptrace!(self, core, D_EVENTS, "Inactivity timer expired for nbr {rid} on {name}");
        self.neigh_sm(core, n, NeighEvent::InactivityTimer);
    }
    fn dbdes_expired(&mut self, core: &mut Core, n: NeighId) {
        let is_master = self.neighbors[n].myimms & dbdes::MS != 0;
        match self.neighbors[n].state {
            NeighState::ExStart => self.send_dbdes(core, n),
            NeighState::Exchange if is_master => self.rxmt_dbdes(core, n),
            NeighState::Full if !is_master => {
                self.neighbors[n].last_dbdes = None;
                core.timer_stop(self.neighbors[n].dbdes_timer);
            }
            _ => {}
        }
    }
    fn lsrq_expired(&mut self, core: &mut Core, n: NeighId) {
        let x = &self.neighbors[n];
        if x.state >= NeighState::Exchange && !x.requests.is_empty() {
            self.send_lsreq(core, n);
        }
    }
    fn lsrt_expired(&mut self, core: &mut Core, n: NeighId) {
        let x = &self.neighbors[n];
        if x.state >= NeighState::Exchange && !x.rxmt.is_empty() {
            self.rxmt_lsupd(core, n);
        }
    }

    /// Create or remove the BFD session according to the interface
    /// (`ospf_neigh_update_bfd`).
    pub fn neigh_update_bfd(&mut self, core: &mut Core, n: NeighId) {
        let x = &self.neighbors[n];
        let i = &self.ifaces[x.ifa];
        match x.bfd {
            None if i.bfd => {
                let hook = move |core: &mut Core, id: ProtoId, status: BfdStatus| {
                    core.with_proto::<OspfProto, _>(id, |p, core| p.neigh_bfd_notify(core, n, status));
                };
                let id = self.id;
                let request = BfdRequest {
                    owner: Owner::Proto(id),
                    addr: x.ip,
                    local: i.ip(),
                    iface: i.iface.clone(),
                    vrf: core.protos[id].vrf.clone(),
                    opts: BfdOptions::default(),
                    status: BfdStatus::default(),
                    session: None,
                    hook: Rc::new(move |core, status| hook(core, id, status)),
                };
                self.neighbors[n].bfd = Some(core.bfd_request(request));
            }
            Some(b) if !i.bfd => {
                self.neighbors[n].bfd = None;
                core.bfd_release(b);
            }
            _ => {}
        }
    }
    /// The address of the neighbor has changed.
    pub fn neigh_restart_bfd(&mut self, core: &mut Core, n: NeighId) {
        if let Some(b) = self.neighbors[n].bfd.take() {
            core.bfd_release(b);
        }
        self.neigh_update_bfd(core, n);
    }
    fn neigh_bfd_notify(&mut self, core: &mut Core, n: NeighId, status: BfdStatus) {
        if status.down && self.neighbors.contains(n) {
            let (rid, name) = self.neigh_name(n);
            ptrace!(self, core, D_EVENTS, "BFD session down for nbr {rid} on {name}");
            self.neigh_sm(core, n, NeighEvent::InactivityTimer);
        }
    }
}

/// Participant of an election.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Candidate {
    id: u32,
    rid: u32,
    ip: IpAddr,
    priority: u8,
    dr: u32,
    bdr: u32,
    iface_id: u32,
}

/// The best of candidates which satisfy a condition.
fn elect(list: &[Candidate], cond: impl Fn(&Candidate) -> bool) -> Option<Candidate> {
    let eligible = list.iter().copied().filter(|c| c.priority > 0 && cond(c));
    eligible.reduce(|best, c| if (c.priority, c.rid) > (best.priority, best.rid) { c } else { best })
}
/// RFC 2328 9.4 (2): the best of those which declare themselves to be backup, or of
/// all others. Those which declare themselves to be designated are excluded.
fn elect_bdr(list: &[Candidate]) -> Option<Candidate> {
    elect(list, |c| c.dr != c.id && c.bdr == c.id).or_else(|| elect(list, |c| c.dr != c.id))
}
/// Both designated routers in the order DR, BDR.
fn elect_both(list: &[Candidate]) -> [Option<Candidate>; 2] {
    let bdr = elect_bdr(list);
    [elect(list, |c| c.dr == c.id).or(bdr), bdr]
}

/// DR election.
impl OspfProto {
    /// (Backup) Designated Router election, described in 9.4 of RFC 2328
    /// (`ospf_dr_election`). It is a part of the interface state machine. We are one
    /// of candidates, so every electing router has the same list.
    pub fn dr_election(&mut self, core: &mut Core, ifa: IfaceId) {
        let ospf2 = self.ospf2;
        let myid = self.router_id;
        let i = &self.ifaces[ifa];
        let candidate = |n: &OspfNeighbor| Candidate {
            id: n.election_id(ospf2),
            rid: n.rid,
            ip: n.ip,
            priority: n.priority,
            dr: n.dr,
            bdr: n.bdr,
            iface_id: n.iface_id,
        };
        let is_twoway = |n: &&OspfNeighbor| n.state >= NeighState::TwoWay;
        let mut list: Vec<_> = self.neighbors_of(ifa).filter(is_twoway).map(candidate).collect();
        let id_of = |rid, ip: IpAddr| if ospf2 { ip.to_ip4().0 } else { rid };
        list.push(Candidate {
            id: id_of(myid, i.ip()),
            rid: myid,
            ip: i.ip(),
            priority: i.priority,
            dr: id_of(i.drid, i.drip),
            bdr: id_of(i.bdrid, i.bdrip),
            iface_id: i.iface_id,
        });

        let mut elected = elect_both(&list);
        // 9.4. (4) - our role has changed, calculate it again with it
        let is_me = |c: Option<Candidate>| c.is_some_and(|c| c.rid == myid);
        let old = [i.drid, i.bdrid];
        if elected.map(is_me) != old.map(|rid| rid == myid) {
            let ids = elected.map(|c| c.map_or(0, |c| c.id));
            if let Some(me) = list.last_mut() {
                [me.dr, me.bdr] = ids;
            }
            elected = elect_both(&list);
        }

        let none = if ospf2 { IpAddr::NONE4 } else { IpAddr::NONE };
        let [dr, bdr] = elected;
        let i = &mut self.ifaces[ifa];
        i.drid = dr.map_or(0, |c| c.rid);
        i.drip = dr.map_or(none, |c| c.ip);
        i.dr_iface_id = dr.map_or(0, |c| c.iface_id);
        i.bdrid = bdr.map_or(0, |c| c.rid);
        i.bdrip = bdr.map_or(none, |c| c.ip);
        let new = [i.drid, i.bdrid];
        let state = match new {
            [dr, _] if dr == myid => IfaceState::Dr,
            [_, bdr] if bdr == myid => IfaceState::Backup,
            _ => IfaceState::DrOther,
        };
        self.iface_chstate(core, ifa, state);

        // Review neighbor adjacencies if DR or BDR changed
        if new != old {
            for n in self.ifaces[ifa].neighbors.clone() {
                if self.neighbors[n].state >= NeighState::TwoWay {
                    self.neigh_sm(core, n, NeighEvent::AdjOk);
                }
            }
        }
        // RFC 2328 12.4 Event 3 - DR change
        if new[0] != old[0] {
            let oa = self.ifaces[ifa].oa;
            self.notify_rt_lsa(oa);
        }
    }
}

/// Commands.
impl OspfProto {
    /// `ospf_sh_neigh`
    fn show_neighbors(&self, core: &Core, cli: &CliRef, patt: Option<&str>) {
        if core.protos[self.id].state != PState::Up {
            cli_msg!(cli, -1013, "{}: is not up", self.name);
            return;
        }
        cli_msg!(cli, -1013, "{}:", self.name);
        cli_msg!(
            cli,
            -1013,
            "{:<12}\t{:>3}\t{:<15}\t{:<5}\t{:<10} {}",
            "Router ID",
            "Pri",
            "     State",
            "DTime",
            "Interface",
            "Router IP"
        );
        for ifa in &self.iface_list {
            let i = &self.ifaces[*ifa];
            if !patt.is_none_or(|p| patmatch::patmatch(p, &i.name)) {
                continue;
            }
            for n in self.neighbors_of(*ifa) {
                let role = match i.ty {
                    IfaceType::Bcast | IfaceType::Nbma if n.rid == i.drid => "DR   ",
                    IfaceType::Bcast | IfaceType::Nbma if n.rid == i.bdrid => "BDR  ",
                    IfaceType::Bcast | IfaceType::Nbma => "Other",
                    _ => "PtP  ",
                };
                let damped = i.neighbor_damped(n.rid, core.now());
                let more = damped.map_or(String::new(), |t| format!(" (damped for {t} s)"));
                cli_msg!(
                    cli,
                    -1013,
                    "{:<12}\t{:>3}\t{}/{role}\t{:>6}\t{:<10} {}{more}",
                    RouterId(n.rid).to_string(),
                    n.priority,
                    n.state.name(),
                    core.timer_remains(n.inact_timer),
                    i.name,
                    n.ip
                );
            }
        }
    }
}

pub const SHOW_NEIGHBORS: CliCommand = CliCommand {
    path: "show ospf neighbors",
    args: "[<name>] [\"<interface>\"]",
    help: "Show information about OSPF neighbors",
    parse: |p| {
        let (name, patt) = (p.opt_proto_name()?, p.opttext()?);
        Ok(Box::new(move |core, cli| {
            core.proto_walk_cmd(cli, name.as_deref(), ProtoClassId::Ospf, |core, pid| {
                if let Some(p) = core.proto_ref::<OspfProto>(pid) {
                    p.show_neighbors(core, cli, patt.as_deref());
                }
            });
        }))
    },
};

#[cfg(test)]
mod tests {
    use super::*;

    fn router(rid: u32, priority: u8, dr: u32, bdr: u32) -> Candidate {
        Candidate { id: rid, rid, ip: IpAddr::NONE, priority, dr, bdr, iface_id: 0 }
    }
    fn elected(list: &[Candidate]) -> [Option<u32>; 2] {
        elect_both(list).map(|c| c.map(|c| c.rid))
    }

    #[test]
    fn election() {
        // Nobody declares anything: the best one becomes both.
        assert_eq!(elected(&[router(1, 1, 0, 0), router(2, 1, 0, 0)]), [Some(2), Some(2)]);
        assert_eq!(elected(&[router(1, 9, 0, 0), router(2, 1, 0, 0)]), [Some(1), Some(1)]);
        // The present ones are kept even if there is a better one.
        let list = [router(1, 1, 1, 2), router(2, 1, 1, 2), router(3, 5, 1, 2)];
        assert_eq!(elected(&list), [Some(1), Some(2)]);
        // More of them declare the same.
        assert_eq!(elected(&[router(1, 1, 1, 0), router(2, 1, 2, 0)]), [Some(2), None]);
        assert_eq!(elected(&[router(1, 1, 3, 1), router(2, 1, 3, 2)]), [Some(2), Some(2)]);
        // Zero priority means no participation.
        assert_eq!(elected(&[router(1, 0, 0, 0), router(2, 0, 2, 0)]), [None, None]);
    }

    #[test]
    fn list_of_lsas() {
        let mut l = LsaList::default();
        let lsa = |id| LsaHeader { id, ..LsaHeader::default() };
        assert!(l.is_empty() && l.first().is_none());
        assert!(l.insert('a', lsa(1)) && l.insert('b', lsa(2)) && l.insert('c', lsa(3)));
        assert!(!l.insert('a', lsa(4)));
        assert_eq!(l.get('a').unwrap().id, 4);
        let keys = |l: &LsaList<char>| l.iter().map(|x| x.1).collect::<String>();
        assert_eq!((keys(&l), l.first()), ("abc".into(), Some(1)));
        assert_eq!((l.remove('a'), l.remove('a')), (Some(1), None));
        assert_eq!((keys(&l), l.first()), ("bc".into(), Some(2)));
        assert!(l.insert('a', lsa(5)));
        assert_eq!(keys(&l), "bca");
        // Added again before items behind it are removed
        assert!(l.remove('c').is_some() && l.insert('c', lsa(6)));
        assert_eq!((keys(&l), l.first(), l.last()), ("bac".into(), Some(2), Some(5)));
        assert_eq!(l.range(3..=4).collect::<Vec<_>>(), [(4, 'a')]);
        assert_eq!((l.remove('c'), l.last()), (Some(5), Some(4)));
        assert_eq!((l.remove('b'), l.first()), (Some(2), Some(4)));
        for _ in 0..1000 {
            assert!(l.insert('d', lsa(7)) && l.remove('d').is_some());
        }
        assert!(keys(&l) == "a" && l.order.len() < 20);
        assert!(l.remove('a').is_some() && l.is_empty() && l.first().is_none() && l.last().is_none());
    }
}
