//! Creation of packets and sessions sending the table.

use crate::auth;
use crate::changes::{Position, TableWalk, Walk};
use crate::config::AuthType;
use crate::iface::{IfaceId, RipIface};
use crate::neighbor::{NeighborId, RipNeighbor};
use crate::packet::{cmd, Block, Header, RouteTemplate, UpdateHeader, BLOCK_LENGTH};
use crate::table::{Advert, Entry, Validity};
use crate::Rip;
use bird_core::log::{log_rl_msg, Level};
use bird_core::prelude::*;

/// The longest delay between two repetitions of a packet, unless `retransmit
/// time` is longer.
const MAX_RETRY_DELAY: Btime = Btime::secs(60);
/// Lost neighbors asked at once.
pub(crate) const MAX_LOST_ASKED: usize = 64;
/// After so many attempts, a neighbor on a demand circuit does not block others.
const MAX_TRIES: u32 = 5;
/// The same for one which has not acknowledged anything yet. Anybody can send packets from new
/// addresses, and changes of routes for all neighbors wait meanwhile.
const FIRST_TRIES: u32 = 2;
/// Until the whole table is sent again to a neighbor which was given up. The time is doubled
/// after each failure.
const TABLE_DELAY: Btime = Btime::secs(10);
const MAX_TABLE_DELAY: Btime = Btime::secs(600);

#[derive(Clone, Copy, Debug)]
pub struct Destination {
    pub addr: IpAddr,
    pub port: u16,
    /// The only neighbor which receives it.
    pub only: Option<NeighborId>,
}

/// Repetition of a packet which was not answered.
#[derive(Clone, Copy, Debug)]
pub struct Retry {
    pub at: Btime,
    pub tries: u32,
}
impl Retry {
    /// Time of the next attempt; delays are getting longer.
    fn after(now: Btime, period: Btime, tries: u32) -> Retry {
        let delay = (period * (1 << tries.min(16))).min(period.max(MAX_RETRY_DELAY));
        Retry { at: now + delay, tries }
    }
}

/// Sending of the table, one packet after another.
pub struct Session {
    to: Destination,
    pos: Position,
    /// Sessions on demand circuits wait for an acknowledgement of every packet.
    demand: Option<Demand>,
}

impl Session {
    #[cfg(test)]
    pub fn is_for_all(&self) -> bool {
        self.to.only.is_none()
    }
    /// Were all neighbors lost for which a packet is repeated? A new one needs the whole table instead.
    pub fn is_abandoned(&self) -> bool {
        let is_waiting = |d: &Demand| d.retry.is_some() && !d.is_acked && d.waiting.is_empty();
        !self.is_unheard() && self.demand.as_ref().is_some_and(is_waiting)
    }
    /// Will that neighbor get the whole table? Its beginning has not been acknowledged yet.
    pub fn is_whole_for(&self, neighbor: Option<NeighborId>) -> bool {
        neighbor.is_some() && self.to.only == neighbor && self.demand.as_ref().is_some_and(|d| d.flush)
    }
}

/// The oldest change to be sent.
#[derive(Clone, Copy, Debug)]
pub struct Changed {
    pub number: u64,
    pub at: Btime,
}

struct Demand {
    /// Position after the last acknowledged packet.
    done: Position,
    /// The packet makes neighbors forget old routes.
    flush: bool,
    /// Time when the oldest withdrawn route which has to be sent is forgotten. Changes
    /// alone are not enough then.
    forgets_at: Btime,
    /// Set when a packet was sent.
    retry: Option<Retry>,
    tries: u32,
    /// Neighbors which have not acknowledged it.
    waiting: Vec<NeighborId>,
    /// Somebody did.
    is_acked: bool,
    /// A neighbor which was heard has got more attempts.
    is_prolonged: bool,
}

/// What neighbors on an interface should know about routes.
struct View {
    iface: IfaceId,
    ifindex: u32,
    has_next_hops: bool,
    split_horizon: bool,
    poison_reverse: bool,
    infinity: u32,
    ng: bool,
}
/// How routes with the same properties look like on an interface.
struct Prepared {
    next_hop: IpAddr,
    metric: u32,
    template: RouteTemplate,
}

impl View {
    /// Next hop and metric of a route, `None` when it is hidden by the split horizon.
    fn advertised(&self, r: &Advert) -> Option<(IpAddr, u32)> {
        if self.split_horizon && r.from.contains(&self.iface) {
            return self.poison_reverse.then_some((IpAddr::NONE, self.infinity));
        }
        // RIPng accepts just link-local addresses.
        let is_usable = |a: IpAddr| if self.ng { a.is_link_local() } else { a.is_ip4() };
        let is_here = self.has_next_hops && r.ifindex == self.ifindex && is_usable(r.next_hop);
        Some((if is_here { r.next_hop } else { IpAddr::NONE }, r.metric))
    }
    /// The same for all routes which share the properties.
    #[inline]
    fn prepare(&self, r: &Advert) -> Option<Prepared> {
        let (next_hop, metric) = self.advertised(r)?;
        Some(Prepared { next_hop, metric, template: RouteTemplate::new(self.ng, r.tag, next_hop, metric) })
    }
}

impl Session {
    /// Is the beginning of a table being offered to everybody, and nobody has got it yet?
    pub fn is_unheard(&self) -> bool {
        self.to.only.is_none() && self.demand.as_ref().is_some_and(|d| d.flush && !d.is_acked)
    }
    pub fn positions(&mut self) -> impl Iterator<Item = &mut Position> {
        [&mut self.pos].into_iter().chain(self.demand.as_mut().map(|d| &mut d.done))
    }
}

impl RipNeighbor {
    /// It has not acknowledged a packet after several attempts.
    fn given_up(&mut self, now: Btime) {
        (self.is_silent, self.has_acked) = (true, false);
        self.table_at = now + (TABLE_DELAY * (1 << self.failures.min(16))).min(MAX_TABLE_DELAY);
        self.failures += 1;
    }
    /// Will it get another chance? All are silent when nothing changes, so nobody waits for a
    /// packet from it. It may be alive: it may refuse updates for a while, for example.
    fn is_worth_retry(&self) -> bool {
        self.is_silent && self.failures > 0 && self.is_proven
    }
}

impl RipIface {
    /// Neighbors which want tables again and again must not delay changes for all.
    fn comes_change_first(&self, now: Btime) -> bool {
        self.was_for_one && self.has_waiting_changes(now)
    }
    pub fn stop_waiting_for(&mut self, n: NeighborId) {
        if let Some(d) = self.session.as_mut().and_then(|s| s.demand.as_mut()) {
            d.waiting.retain(|x| *x != n);
        }
    }
    /// The next update has another number.
    fn next_update(&mut self) {
        self.seq = self.seq.wrapping_add(1);
        // Do not mistake numbers for old ones when all were used.
        if self.seq.wrapping_sub(self.first_seq) > u16::MAX / 2 {
            self.first_seq = self.first_seq.wrapping_add(1);
        }
    }
    /// Was an update with the number sent since the last start?
    fn has_sent(&self, seq: u16) -> bool {
        self.seq.wrapping_sub(seq) <= self.seq.wrapping_sub(self.first_seq)
    }
    /// Start of an update or a request. Packets of an update have the same
    /// sequence number, so nothing happens when they are reordered. It is a time to
    /// be higher after a restart (`rip_update_csn`).
    ///
    /// On a demand circuit, each packet has the present time and never more. One which is
    /// repeated with an old number, or one sent after a quick restart, would be refused for ever
    /// by a neighbor which has seen a higher number.
    fn next_sequence(&mut self, now_real: Btime) {
        if self.cf.auth_type == AuthType::Cryptographic {
            let least = self.auth_seq.saturating_add(!self.cf.demand_circuit as u32);
            self.auth_seq = (now_real.to_s() as u32).max(least);
        }
    }
}

impl Rip {
    /// Beginning of a packet including the space for authentication.
    fn new_packet(&mut self, id: IfaceId, command: u8, update: Option<UpdateHeader>) -> Vec<u8> {
        let cf = &self.ifaces[id].cf;
        let mut pkt = std::mem::take(&mut self.buf);
        pkt.clear();
        Header { command, version: cf.version, update }.write(&mut pkt);
        if cf.auth_type != AuthType::None {
            pkt.resize(pkt.len() + BLOCK_LENGTH, 0);
        }
        pkt
    }
    fn send_packet(
        &mut self,
        core: &mut Core,
        id: IfaceId,
        mut pkt: Vec<u8>,
        addr: IpAddr,
        port: u16,
    ) -> SkSend {
        let i = &mut self.ifaces[id];
        let Some(sk) = i.sock else { return SkSend::Error };
        let is_demand = matches!(pkt[0], cmd::UPDATE_REQUEST..=cmd::UPDATE_ACK);
        if is_demand {
            i.next_sequence(core.now_real());
        }
        let header = Header { command: 0, version: 0, update: is_demand.then(UpdateHeader::default) };
        let seq = if i.was_authenticated { i.auth_seq } else { 0 };
        let result = if auth::seal(&i.cf, &mut pkt, header.length(), seq, core.now_real()) {
            i.was_authenticated = true;
            core.sk_send_to(sk, &pkt, addr, port)
        } else {
            // Without authentication, it would be ignored.
            let name = &core.protos[self.id].name;
            log_rl_msg(
                &mut self.log_key,
                Level::Err,
                format_args!("{name}: No suitable password found for authentication"),
            );
            SkSend::Error
        };
        self.buf = pkt;
        result
    }

    /// Ask neighbors for their tables (`rip_send_request`).
    pub(crate) fn send_request(&mut self, core: &mut Core, id: IfaceId) {
        let i = &mut self.ifaces[id];
        i.request = None;
        let to = i.everybody();
        self.await_tables(core, id);
        self.request_from(core, id, to.addr);
    }
    /// An update response has to come on a demand circuit, or the request is repeated.
    pub(crate) fn await_tables(&mut self, core: &mut Core, id: IfaceId) {
        let i = &mut self.ifaces[id];
        if i.is_active() && i.cf.demand_circuit {
            let new = Retry::after(core.now(), i.cf.retransmit_time, 0);
            // Something has changed, so it makes sense to try soon again.
            i.request = Some(i.request.filter(|old| old.at < new.at).unwrap_or(new));
            self.schedule_retry(core, id);
        }
    }
    /// Known neighbors on a demand circuit whose whole table was not received.
    pub(crate) fn unheard_neighbors(&self, id: IfaceId) -> Vec<IpAddr> {
        let i = &self.ifaces[id];
        let all = i.neighbors.iter().filter_map(|n| self.neighbors.get(*n));
        all.filter(|n| !n.has_sent_table).map(|n| n.addr).chain(i.lost.iter().copied()).collect()
    }
    /// Lost neighbors take turns.
    pub(crate) fn neighbors_to_ask(&mut self, id: IfaceId) -> Vec<IpAddr> {
        let mut list = self.unheard_neighbors(id);
        let i = &mut self.ifaces[id];
        // Lost ones are at the end of the list.
        let asked = i.lost.len().min(MAX_LOST_ASKED);
        list.truncate(list.len() - i.lost.len() + asked);
        i.lost.rotate_left(asked);
        if i.neighbors.is_empty() {
            list = vec![i.addr];
        }
        list
    }
    /// Somebody has not answered the request.
    fn repeat_request(&mut self, core: &mut Core, id: IfaceId) {
        let list = self.neighbors_to_ask(id);
        let i = &mut self.ifaces[id];
        for n in &i.neighbors {
            // The original does not answer when it has nothing to send.
            let is_missing = |n: &&mut RipNeighbor| !n.has_sent_table && n.routes > 0;
            if let Some(n) = self.neighbors.get_mut(*n).filter(is_missing) {
                n.unanswered_since.get_or_insert(core.now());
            }
        }
        let tries = i.request.map_or(0, |r| r.tries + 1);
        i.request = (!list.is_empty()).then(|| Retry::after(core.now(), i.cf.retransmit_time, tries));
        list.into_iter().for_each(|addr| self.request_from(core, id, addr));
    }
    /// Ask one neighbor or all of them.
    pub(crate) fn request_from(&mut self, core: &mut Core, id: IfaceId, addr: IpAddr) {
        let (ng, infinity) = (self.is_ng(), self.conf().infinity);
        let i = &mut self.ifaces[id];
        i.next_sequence(core.now_real());
        trace!(core, self.id, D_PACKETS, "Sending request via {}", i.iface.name);
        let port = i.cf.port;
        let mut pkt = if i.cf.demand_circuit {
            self.new_packet(id, cmd::UPDATE_REQUEST, Some(UpdateHeader::default()))
        } else {
            self.new_packet(id, cmd::REQUEST, None)
        };
        Block::whole_table(ng, infinity).write(&mut pkt);
        self.send_packet(core, id, pkt, addr, port);
    }
    /// `rip_send_ack`
    pub(crate) fn send_ack(&mut self, core: &mut Core, id: IfaceId, to: IpAddr, update: UpdateHeader) {
        let i = &self.ifaces[id];
        trace!(core, self.id, D_PACKETS, "Sending acknowledge via {}", i.iface.name);
        let port = i.cf.port;
        let pkt = self.new_packet(id, cmd::UPDATE_ACK, Some(update));
        self.send_packet(core, id, pkt, to, port);
    }
    /// Make neighbors on a demand circuit forget all routes. Nobody waits for
    /// an acknowledgement, as the interface is going down (`rip_send_flush`).
    pub(crate) fn send_flush(&mut self, core: &mut Core, id: IfaceId) {
        let i = &mut self.ifaces[id];
        trace!(core, self.id, D_PACKETS, "Sending response via {}", i.iface.name);
        let (to, seq) = (i.everybody(), i.seq);
        i.next_update();
        let pkt = self.new_packet(id, cmd::UPDATE_RESPONSE, Some(UpdateHeader { flush: true, seq }));
        self.send_packet(core, id, pkt, to.addr, to.port);
    }
    /// Answer a request for specific routes by filling in their metrics. This is
    /// for diagnostics, so there is no split horizon (RFC 2453, section 3.9.1).
    pub(crate) fn send_answer(
        &mut self,
        core: &mut Core,
        id: IfaceId,
        to: (IpAddr, u16),
        requested: impl Iterator<Item = Block>,
    ) {
        // It would replace a packet of an update which waits for a slow link.
        if self.ifaces[id].sock.is_some_and(|sk| !core.sk_tx_buffer_empty(sk)) {
            return;
        }
        // It has the sequence number of the last update. Numbers must not grow quicker than the
        // time, or they would be lower after a restart.
        let infinity = self.conf().infinity;
        let mut pkt = self.new_packet(id, cmd::RESPONSE, None);
        let subnet = self.subnet_with(id, to.0);
        for mut b in requested {
            if pkt.len() + BLOCK_LENGTH > self.ifaces[id].tx_length {
                break;
            }
            let en = b.network(subnet.as_ref()).and_then(|n| self.table.find(&n));
            let is_known = |en: &&Entry| en.valid == Validity::Valid;
            b.set_metric(
                en.filter(is_known).and_then(|en| en.out.as_ref()).map_or(infinity, |out| out.metric),
            );
            b.write(&mut pkt);
        }
        trace!(core, self.id, D_PACKETS, "Sending response via {}", self.ifaces[id].iface.name);
        self.send_packet(core, id, pkt, to.0, to.1);
    }

    // Sessions

    /// Start sending of routes changed since the given change, or of the whole table. It ends
    /// during the call or it is continued by hooks. The previous session is abandoned
    /// (`rip_send_table`).
    pub(crate) fn send_table(
        &mut self,
        core: &mut Core,
        id: IfaceId,
        to: Destination,
        since: Option<Changed>,
    ) {
        self.reset_session(core, id);
        let i = &mut self.ifaces[id];
        i.next_sequence(core.now_real());
        let pos = since.map_or(Position::Table(0), |c| Position::Change(c.number));
        let garbage_time = i.cf.garbage_time;
        let demand = i.cf.demand_circuit.then(|| Demand {
            done: pos,
            flush: since.is_none(),
            forgets_at: since.map_or(Btime::INFINITY, |c| c.at + garbage_time),
            retry: None,
            tries: 0,
            waiting: vec![],
            is_acked: false,
            is_prolonged: false,
        });
        i.was_for_one = to.only.is_some();
        i.session = Some(Session { to, pos, demand });
        self.continue_session(core, id);
    }
    pub(crate) fn reset_session(&mut self, core: &mut Core, id: IfaceId) {
        let i = &mut self.ifaces[id];
        let Some(s) = i.session.take() else { return };
        if s.demand.is_some_and(|d| d.retry.is_some()) {
            i.next_update();
            self.schedule_retry(core, id);
        }
    }
    pub(crate) fn continue_session(&mut self, core: &mut Core, id: IfaceId) {
        while self.send_response(core, id) {}
    }
    /// Send the next packet. Returns whether another one can follow immediately
    /// (`rip_send_response`).
    fn send_response(&mut self, core: &mut Core, id: IfaceId) -> bool {
        let Some(i) = self.ifaces.get_mut(id) else { return false };
        let Some(s) = &mut i.session else { return false };
        if let Some(d) = &mut s.demand {
            if d.retry.is_some() {
                return false;
            }
            if core.now() >= d.forgets_at && s.pos != Position::End {
                (d.done, d.flush, d.forgets_at) = (Position::Table(0), true, Btime::INFINITY);
                s.pos = d.done;
            }
        }
        let (to, seq) = (s.to, i.seq);
        let update = s.demand.as_ref().map(|d| UpdateHeader { flush: d.flush, seq });
        let command = if update.is_some() { cmd::UPDATE_RESPONSE } else { cmd::RESPONSE };
        let mut pkt = self.new_packet(id, command, update);
        let start = pkt.len();
        let pos = self.fill_routes(core, id, &mut pkt);

        // On demand circuits, an empty table is important, too.
        if pkt.len() == start && !update.is_some_and(|u| u.flush) {
            self.buf = pkt;
            self.end_session(core, id);
            return false;
        }
        let i = &mut self.ifaces[id];
        let Some(s) = &mut i.session else { return false };
        s.pos = pos;
        if let Some(d) = &mut s.demand {
            d.retry = Some(Retry::after(core.now(), i.cf.retransmit_time, d.tries));
            d.is_acked = false;
            d.waiting = match s.to.only {
                Some(n) => vec![n],
                None => i.neighbors.iter().copied().filter(|n| !self.neighbors[*n].is_silent).collect(),
            };
            for n in &d.waiting {
                if let Some(n) = self.neighbors.get_mut(*n) {
                    n.unanswered_since.get_or_insert(core.now());
                }
            }
            self.schedule_retry(core, id);
        }
        trace!(core, self.id, D_PACKETS, "Sending response via {}", self.ifaces[id].iface.name);
        let result = self.send_packet(core, id, pkt, to.addr, to.port);
        if result == SkSend::Error {
            self.session_failed(core, id);
        }
        result == SkSend::Done
    }
    /// Add routes from the position of the session. Returns the position behind
    /// them.
    fn fill_routes(&self, core: &Core, id: IfaceId, pkt: &mut Vec<u8>) -> Position {
        match self.ifaces[id].session.as_ref().map_or(Position::End, |s| s.pos) {
            Position::Table(c) => self.put_routes(core, id, pkt, TableWalk::new(&self.table, c)),
            Position::Change(number) => {
                self.put_routes(core, id, pkt, self.changes.since(&self.table, number))
            }
            Position::End => Position::End,
        }
    }
    /// Add as many entries as possible. Returns the position of the first one which has
    /// not been processed.
    pub(crate) fn put_routes<'a>(
        &self,
        core: &Core,
        id: IfaceId,
        pkt: &mut Vec<u8>,
        mut entries: impl Walk<'a>,
    ) -> Position {
        let i = &self.ifaces[id];
        let ng = self.is_ng();
        let view = View {
            iface: id,
            ifindex: i.iface.index.get(),
            has_next_hops: i.has_next_hops(),
            split_horizon: i.cf.split_horizon,
            poison_reverse: i.cf.poison_reverse,
            infinity: self.conf().infinity,
            ng,
        };
        let is_v1 = !ng && i.cf.version == 1;
        let max = i.tx_length.saturating_sub(if ng { 2 * BLOCK_LENGTH } else { BLOCK_LENGTH });
        let (start, now) = (pkt.len(), core.now());
        let mut last_next_hop = IpAddr::NONE;
        let mut last: Option<(&Rc<Advert>, Option<Prepared>)> = None;
        while let Some(en) = entries.next() {
            let is_wanted = match en.valid {
                Validity::Dummy => false,
                Validity::Valid => true,
                Validity::Stale => en.changed + i.cf.garbage_time > now,
            };
            if !is_wanted {
                continue;
            }
            // A packet has at least one route, whatever its limit is.
            if pkt.len() > max && pkt.len() > start {
                return entries.last_position();
            }
            let Some(out) = &en.out else { continue };
            if !last.as_ref().is_some_and(|(advert, _)| Rc::ptr_eq(advert, out)) {
                last = Some((out, view.prepare(out)));
            }
            let Some((_, Some(p))) = &last else { continue };
            if ng && p.next_hop != last_next_hop {
                last_next_hop = p.next_hop;
                Block::next_hop(p.next_hop).write(pkt);
            }
            if !is_v1 {
                p.template.write(&en.addr, pkt);
            } else if let Block::V4(b) = Block::route(&en.addr, 0, IpAddr::NONE, p.metric) {
                // It has no mask, so just classful networks, hosts and the default
                // route can be described.
                if b.class_length() == en.addr.pxlen() {
                    Block::V4(b.into_v1()).write(pkt);
                }
            }
        }
        Position::End
    }
    /// Everything was sent and acknowledged.
    fn end_session(&mut self, core: &mut Core, id: IfaceId) {
        let i = &mut self.ifaces[id];
        i.session = None;
        let is_enough = i.comes_change_first(core.now());
        self.schedule_retry(core, id);
        self.schedule_update(core, id);
        if !is_enough {
            self.serve_returned(core, id);
        }
    }
    /// The packet was not sent. On demand circuits, it will be repeated.
    fn session_failed(&mut self, core: &mut Core, id: IfaceId) {
        let i = &mut self.ifaces[id];
        if i.session.as_ref().is_some_and(|s| s.demand.is_none()) {
            i.session = None;
            self.schedule_update(core, id);
        }
    }
    /// `rip_err_hook`
    pub(crate) fn socket_error(&mut self, core: &mut Core, id: IfaceId, errno: i32) {
        let Some(i) = self.ifaces.get(id) else { return };
        log_err!(
            "{}: Socket error on {}: {}",
            self.name(core),
            i.iface.name,
            bird_core::sys::strerror(errno)
        );
        self.session_failed(core, id);
    }

    // Demand circuits

    /// A neighbor was heard for the first time. If it does not get the whole table now, it
    /// needs it: it may have been here before a restart of this router, with old routes.
    pub(crate) fn greet_neighbor(&mut self, core: &mut Core, id: IfaceId, n: NeighborId, has_table: bool) {
        if self.ifaces[id].session.as_ref().is_some_and(|s| s.is_abandoned()) {
            self.reset_session(core, id);
            self.schedule_update(core, id);
        }
        let session = self.ifaces[id].session.as_mut();
        let to_all = session.filter(|s| s.to.only.is_none()).and_then(|s| s.demand.as_mut());
        let is_whole = to_all.filter(|d| d.flush).is_some_and(|d| {
            d.waiting.push(n);
            true
        });
        if !has_table && !is_whole {
            // Nothing else is worth waiting for it.
            self.neighbors[n].is_silent = true;
            self.neighbors[n].needs_table = true;
            self.serve_returned(core, id);
        }
    }
    /// Set the timer to the nearest repetition.
    fn schedule_retry(&self, core: &mut Core, id: IfaceId) {
        let i = &self.ifaces[id];
        let packet = i.session.as_ref().and_then(|s| s.demand.as_ref()).and_then(|d| d.retry);
        let is_free = i.session.is_none() && i.is_active();
        let neighbors = i.neighbors.iter().filter(|_| is_free).filter_map(|n| self.neighbors.get(*n));
        let table = neighbors.filter(|n| n.is_worth_retry()).map(|n| n.table_at);
        match packet.iter().chain(&i.request).map(|r| r.at).chain(table).min() {
            Some(at) => core.timer_set(i.retry_timer, at),
            None => core.timer_stop(i.retry_timer),
        }
    }
    /// `rip_rxmt_timeout`
    pub(crate) fn retry_timer(&mut self, core: &mut Core, id: IfaceId) {
        let Some(i) = self.ifaces.get(id) else { return };
        let now = core.now();
        if i.request.is_some_and(|r| r.at <= now) {
            self.repeat_request(core, id);
        }
        let packet = self.ifaces[id].session.as_ref().and_then(|s| s.demand.as_ref()).and_then(|d| d.retry);
        if packet.is_some_and(|r| r.at <= now) {
            self.repeat_response(core, id);
        }
        self.retry_silent(core, id);
        self.schedule_retry(core, id);
    }
    /// Neighbors which were given up get another chance.
    fn retry_silent(&mut self, core: &mut Core, id: IfaceId) {
        let (i, now) = (&self.ifaces[id], core.now());
        if i.session.is_some() {
            return;
        }
        let comes_later = i.comes_change_first(now);
        let mut is_time = false;
        for n in &i.neighbors {
            let Some(n) = self.neighbors.get_mut(*n).filter(|n| n.is_worth_retry() && n.table_at <= now) else {
                continue;
            };
            n.table_at = now + if comes_later { Btime::secs(1) } else { TABLE_DELAY };
            n.needs_table |= !comes_later;
            is_time |= !comes_later;
        }
        if is_time {
            self.serve_returned(core, id);
        }
    }
    /// Nobody or not everybody has acknowledged a packet.
    fn repeat_response(&mut self, core: &mut Core, id: IfaceId) {
        let i = &mut self.ifaces[id];
        let Some(s) = &mut i.session else { return };
        let Some(d) = &mut s.demand else { return };
        d.tries += 1;
        // Do not wait for a neighbor which is dead when others are alive.
        if d.waiting.is_empty() && d.is_acked {
            return self.response_acked(core, id);
        }
        let has_acked = |n: &NeighborId| self.neighbors.get(*n).is_some_and(|n| n.has_acked);
        let limit = if d.waiting.iter().any(has_acked) { MAX_TRIES } else { FIRST_TRIES };
        if d.tries >= limit && (d.is_acked || s.to.only.is_some()) {
            for n in std::mem::take(&mut d.waiting) {
                if let Some(n) = self.neighbors.get_mut(n) {
                    n.given_up(core.now());
                }
            }
            if s.to.only.is_none() {
                return self.response_acked(core, id);
            }
            self.reset_session(core, id);
            return self.end_session(core, id);
        }
        // Send everything since the last acknowledged packet again.
        s.pos = d.done;
        d.retry = None;
        i.next_update();
        self.continue_session(core, id);
    }
    /// All neighbors have the packet, so another one can be sent.
    fn response_acked(&mut self, core: &mut Core, id: IfaceId) {
        let i = &mut self.ifaces[id];
        let Some(s) = &mut i.session else { return };
        let Some(d) = &mut s.demand else { return };
        d.done = s.pos;
        d.flush = false;
        d.retry = None;
        (d.tries, d.is_prolonged) = (0, false);
        i.next_update();
        self.schedule_retry(core, id);
        self.continue_session(core, id);
    }
    /// `rip_receive_ack`
    pub(crate) fn receive_ack(&mut self, core: &mut Core, id: IfaceId, from: NeighborId, seq: u16) {
        let i = &mut self.ifaces[id];
        let expected = i.seq;
        let Some(n) = self.neighbors.get_mut(from) else { return };
        let (addr, name) = (n.addr, i.iface.name.clone());
        trace!(core, self.id, D_PACKETS, "Acknowledge received from {addr} on {name}");
        (n.has_acked, n.is_proven, n.failures, n.unanswered_since) = (true, true, 0, None);
        // It may have missed something unless it is just getting the whole table.
        let is_served = i.session.as_ref().is_some_and(|s| s.to.only == Some(from));
        // When both routers were restarted, it cannot know that an update is from the time
        // before. It has just accepted such one, perhaps instead of all newer ones.
        let is_misled = !i.has_sent(seq);
        n.needs_table |= (std::mem::take(&mut n.is_silent) || is_misled) && !is_served;
        let pending = i.session.as_mut().and_then(|s| s.demand.as_mut()).filter(|d| d.retry.is_some());
        match pending {
            Some(d) if seq == expected => {
                d.is_acked = true;
                d.waiting.retain(|n| *n != from);
                if d.waiting.is_empty() {
                    self.response_acked(core, id);
                }
            }
            // Delayed or from another neighbor, when one was enough.
            _ if seq == expected.wrapping_sub(1) => {}
            Some(_) => self.log_packet(
                core,
                Level::Remote,
                format_args!(
                    "Bad acknowledge packet from {addr} via {name} - mismatched sequence number (rcv {seq}, old {expected})"
                ),
            ),
            None => self.log_packet(
                core,
                Level::Remote,
                format_args!("Bad acknowledge packet from {addr} via {name} - no pending response"),
            ),
        }
        self.serve_returned(core, id);
    }
    /// A neighbor is certainly alive. Do not wait long before next attempts, and
    /// if it was dead, send it everything.
    pub(crate) fn neighbor_heard(&mut self, core: &mut Core, id: IfaceId, from: NeighborId) {
        let Some(n) = self.neighbors.get_mut(from) else { return };
        let (now, has_acked) = (core.now(), n.has_acked);
        if n.is_silent && n.failures > 0 && now >= n.table_at {
            n.needs_table = true;
            self.serve_returned(core, id);
        }
        let demand = self.ifaces[id].session.as_mut().and_then(|s| s.demand.as_mut());
        let Some(d) = demand.filter(|d| d.waiting.contains(&from)) else { return };
        // Just once for a packet, or others might wait forever.
        if has_acked && !std::mem::replace(&mut d.is_prolonged, true) {
            d.tries = 0;
        }
        self.repeat_soon(core, id);
    }
    /// Shorten the delay before the next repetition.
    pub(crate) fn repeat_soon(&mut self, core: &mut Core, id: IfaceId) {
        let i = &mut self.ifaces[id];
        let soon = core.now() + i.cf.retransmit_time;
        if let Some(r) = i.session.as_mut().and_then(|s| s.demand.as_mut()?.retry.as_mut()) {
            r.at = r.at.min(soon);
            self.schedule_retry(core, id);
        }
    }
    /// Send the whole table to a neighbor which has not acknowledged some updates or whose
    /// request could not be answered at once.
    fn serve_returned(&mut self, core: &mut Core, id: IfaceId) {
        let i = &self.ifaces[id];
        if i.session.is_some() || !i.is_active() {
            return;
        }
        let Some(n) = i.neighbors.iter().copied().find(|n| self.neighbors[*n].needs_table) else { return };
        let port = i.cf.port;
        let nbr = &mut self.neighbors[n];
        nbr.needs_table = false;
        let to = Destination { addr: nbr.addr, port, only: Some(n) };
        self.send_table(core, id, to, None);
    }
}
