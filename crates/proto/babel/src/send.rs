//! Queue of messages and their sending.

use crate::auth::{self, PseudoHeader};
use crate::config::{BabelConfig, IHU_INTERVAL_FACTOR};
use crate::iface::{BabelIface, IfaceId, IP6_BABEL_ROUTERS};
use crate::neighbor::{clock, BabelNeighbor, NeighborId};
use crate::packet::{Message, Seqno, Update, Writer, INFINITY};
use crate::table::{Entry, EntryId, Request, Validity, SOURCE_EXPIRY};
use crate::Babel;
use bird_core::lib::ip::RouterId64;
use bird_core::log::{log_rl_msg, Level};
use bird_core::prelude::*;
use bird_core::sys::strerror;
use std::collections::VecDeque;

/// Time given to neighbors for an acknowledgment (RFC 8966, appendix B).
const ACK_INTERVAL: Btime = Btime::millis(200);
/// Length of a request for an acknowledgment.
const ACK_REQUEST_LENGTH: usize = 8;
/// An urgent update is repeated so many times, with growing delays.
const MAX_REPETITIONS: u32 = 3;
/// More packets are not guarded by acknowledgments, regular updates suffice.
const MAX_PENDING: usize = 256;
/// The same for the sum of their numbers of neighbors: hundreds of neighbors may miss each of
/// many packets, but not thousands of them.
const MAX_WAITING: usize = 1 << 16;
/// When more neighbors have not acknowledged an update, it is repeated for all of them together.
/// Otherwise, somebody with many addresses who never acknowledges anything would get
/// thousands of packets for each lost route.
const MAX_ADDRESSEES: usize = 4;
/// So many packets for single neighbors may precede one for all of them.
const MAX_UNICAST: u32 = 8;

/// Something waiting for transmission. The whole table may be in a queue, therefore
/// updates are created at the last moment, according to the present state of entries.
enum Item {
    Message(Box<Message>),
    Entry(EntryId, Urgency),
    /// Request of an entry for a newer route from the router with the given ID.
    /// It is forgotten when it was answered meanwhile.
    Request(EntryId, u64),
}

/// Has an update to be acknowledged?
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Urgency {
    /// No, and nothing is sent when there is no route any more.
    Normal,
    /// Yes. It was repeated so many times already.
    Urgent(u32),
}

/// Messages to be sent by an interface. Packets are created when they can be
/// passed to the kernel.
#[derive(Default)]
pub struct Queue {
    multicast: VecDeque<Item>,
    unicast: VecDeque<(IpAddr, Item)>,
    /// Packets for single neighbors sent since the last one for all.
    unicast_sent: u32,
    /// The kernel does not take more packets now.
    is_blocked: bool,
}

/// The whole table was in a queue with more places.
const LARGE: usize = 1024;
/// So many answers may wait besides other messages. A neighbor asks again for those which
/// are left out. Without this limit, a flood of requests would fill the memory while the
/// kernel looks for the addresses of their senders.
const MAX_ANSWERS: usize = 1024;

impl Queue {
    /// Is it so long that its memory should be returned to the system?
    fn is_large(&self) -> bool {
        self.multicast.capacity().max(self.unicast.capacity()) > LARGE
    }
    /// The kernel takes packets only later.
    #[cfg(test)]
    pub fn block(&mut self) {
        self.is_blocked = true;
    }
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.multicast.len() + self.unicast.len()
    }
    pub fn clear(&mut self) {
        self.multicast.clear();
        self.unicast.clear();
    }
    fn is_empty(&self) -> bool {
        self.multicast.is_empty() && self.unicast.is_empty()
    }
    /// Destination of the next packet, `None` for all neighbors. Answers go first, but a flood of
    /// requests must not stop hellos: all neighbors would lose us.
    fn next_target(&mut self) -> Option<IpAddr> {
        if self.unicast_sent >= MAX_UNICAST && !self.multicast.is_empty() {
            self.unicast_sent = 0;
            return None;
        }
        self.unicast_sent += 1;
        self.unicast.front().map(|(to, _)| *to)
    }
    /// The next item for the destination.
    fn front(&mut self, to: Option<IpAddr>) -> Option<&mut Item> {
        match to {
            None => self.multicast.front_mut(),
            Some(to) => self.unicast.front_mut().filter(|(a, _)| *a == to).map(|(_, item)| item),
        }
    }
    fn pop(&mut self, to: Option<IpAddr>) {
        if to.is_some() {
            self.unicast.pop_front();
        } else {
            self.multicast.pop_front();
        }
        if self.unicast.is_empty() && self.unicast.capacity() > LARGE {
            self.unicast = VecDeque::new();
        }
        if self.multicast.is_empty() && self.multicast.capacity() > LARGE {
            self.multicast = VecDeque::new();
        }
    }
    /// Remove updates which are replaced by a complete update. Retractions of networks which
    /// are not there have to stay, somebody has asked for them.
    fn remove_updates(&mut self) {
        self.multicast.retain(|i| !matches!(i, Item::Entry(..)));
    }
    /// Remove hellos, and IHU messages, which are repeated soon.
    fn remove_hellos(&mut self) {
        let is_regular = |m: &Message| matches!(m, Message::Hello { .. } | Message::Ihu { .. });
        self.multicast.retain(|i| !matches!(i, Item::Message(m) if is_regular(m)));
    }
}

/// Urgent updates sent in one packet.
pub struct PendingAck {
    nonce: u16,
    entries: Vec<EntryId>,
    /// Neighbors which have not acknowledged it yet.
    waiting: Vec<NeighborId>,
    repetitions: u32,
    /// Time of the next repetition.
    pub expires: Btime,
}

impl BabelIface {
    /// A neighbor has received a packet.
    pub fn acknowledge(&mut self, nonce: u16, by: NeighborId) {
        for p in self.pending.iter_mut().filter(|p| p.nonce == nonce) {
            p.waiting.retain(|n| *n != by);
        }
        self.pending.retain(|p| !p.waiting.is_empty());
    }

    /// Update about an entry, `None` when the next hop is not known.
    fn update(&self, en: &Entry) -> Option<Update> {
        let next_hop = self.next_hop(&en.addr);
        (!next_hop.is_zero()).then(|| Update {
            net: Some(en.addr.clone()),
            interval: self.cf.update_interval,
            seqno: en.seqno,
            metric: en.metric,
            router_id: en.router_id,
            next_hop,
        })
    }
    /// The update to be sent now. Neighbors which should have acknowledged one have to know
    /// about a lost route too.
    fn present_update(&self, en: &Entry, urgency: Urgency) -> Option<Update> {
        match (en.valid, urgency) {
            (Validity::Dummy, Urgency::Normal) => None,
            (Validity::Dummy, Urgency::Urgent(_)) => {
                let next_hop = self.next_hop(&en.addr);
                let (net, interval) = (Some(en.addr.clone()), self.cf.update_interval);
                Some(Update { net, interval, seqno: en.seqno, metric: INFINITY, router_id: 0, next_hop })
            }
            _ => self.update(en),
        }
    }
    /// A retraction is an update with the infinite metric.
    fn retraction(&self, net: Option<NetAddr>, seqno: Seqno) -> Message {
        let next_hop = net.as_ref().map_or(IpAddr::NONE, |n| self.next_hop(n));
        let interval = self.cf.update_interval;
        Message::Update(Update { net, interval, seqno, metric: INFINITY, router_id: 0, next_hop })
    }
    /// `babel_build_ihu`
    fn ihu(&self, n: &BabelNeighbor) -> Message {
        let timestamps = n.last_timestamp.filter(|_| self.cf.send_timestamps);
        Message::Ihu {
            to: Some(n.addr),
            rxcost: n.rxcost,
            interval: self.cf.ihu_interval,
            timestamps: timestamps.map(|(sent, received)| (sent, clock(received))),
        }
    }
}

impl Babel {
    // Queue

    /// Send to all neighbors on an interface (`babel_enqueue`).
    fn enqueue(&mut self, core: &mut Core, id: IfaceId, message: Message) {
        let i = &mut self.ifaces[id];
        if i.is_up {
            i.queue.multicast.push_back(Item::Message(Box::new(message)));
            schedule(core, i);
        }
    }
    /// Something caused by a received packet, which is left out when too much is waiting.
    fn answer(&mut self, core: &mut Core, id: IfaceId, to: IpAddr, message: Message) {
        if self.ifaces[id].queue.unicast.len() < MAX_ANSWERS {
            self.enqueue_unicast(core, id, to, message);
        }
    }
    /// Is there a place for an answer to all neighbors? The whole table may be waiting, too.
    pub(crate) fn may_answer_to_all(&self, id: IfaceId) -> bool {
        self.ifaces[id].queue.multicast.len() < self.tables.len() + MAX_ANSWERS
    }
    /// So many messages for all neighbors may wait when the kernel does not take them: the whole
    /// table and requests for lost routes of the same length.
    fn max_multicast(&self) -> usize {
        2 * self.tables.len() + MAX_ANSWERS
    }
    /// `babel_send_unicast`
    fn enqueue_unicast(&mut self, core: &mut Core, id: IfaceId, to: IpAddr, message: Message) {
        let i = &mut self.ifaces[id];
        if i.is_up {
            i.queue.unicast.push_back((to, Item::Message(Box::new(message))));
            schedule(core, i);
        }
    }
    pub(crate) fn socket_ready(&mut self, core: &mut Core, id: IfaceId) {
        if let Some(i) = self.ifaces.get_mut(id) {
            i.queue.is_blocked = false;
            self.send_queue(core, id);
        }
    }
    /// `babel_err_hook`
    pub(crate) fn socket_error(&mut self, core: &mut Core, id: IfaceId, errno: i32) {
        let Some(i) = self.ifaces.get_mut(id) else { return };
        log_err!("{}: Socket error on {}: {}", core.protos[self.id].name, i.iface.name, strerror(errno));
        if i.sock.is_some_and(|sk| core.sk_tx_buffer_empty(sk)) {
            i.queue.is_blocked = false;
            schedule(core, i);
        }
    }

    /// Send everything in the queue (`babel_send_queue`).
    pub(crate) fn send_queue(&mut self, core: &mut Core, id: IfaceId) {
        let Some(i) = self.ifaces.get(id) else { return };
        let was_large = i.queue.is_large();
        self.send_packets(core, id);
        if was_large && !self.ifaces[id].queue.is_large() {
            core.many_released(usize::MAX);
        }
        self.watch_pending(core, id);
    }
    fn send_packets(&mut self, core: &mut Core, id: IfaceId) {
        loop {
            let Some(i) = self.ifaces.get_mut(id).filter(|i| !i.queue.is_blocked && !i.queue.is_empty())
            else {
                return;
            };
            let (Some(sk), port) = (i.sock, i.cf.port) else { return };
            let target = i.queue.next_target();
            let to = target.unwrap_or(IP6_BABEL_ROUTERS.into());
            let Some(pkt) = self.next_packet(core, id, target, to) else { continue };
            let result = core.sk_send_to(sk, &pkt, to, port);
            self.buf = pkt;
            let queue = &mut self.ifaces[id].queue;
            match result {
                SkSend::Done => {}
                SkSend::Sleep => queue.is_blocked = true,
                // Regular messages will come again, and important ones are repeated
                // without acknowledgments.
                SkSend::Error if target.is_none() => queue.multicast.clear(),
                SkSend::Error => {}
            }
        }
    }
    /// Create a packet from messages for one destination. There is none when the
    /// first message is too long (`babel_write_queue`).
    fn next_packet(
        &mut self,
        core: &Core,
        id: IfaceId,
        target: Option<IpAddr>,
        to: IpAddr,
    ) -> Option<Vec<u8>> {
        let i = self.ifaces.get_mut(id)?;
        let limit = i.body_limit.saturating_sub(ACK_REQUEST_LENGTH);
        // Neighbors may use an update nearly for this time without another one.
        let source_expiry = SOURCE_EXPIRY.max(self.cf.spec::<BabelConfig>().hold_time);
        let mut w = Writer::new(std::mem::take(&mut self.buf), limit, i.local);
        let (mut urgent, mut repetitions) = (vec![], 0);
        while let Some(next) = i.queue.front(target) {
            let mut urgent_entry = None;
            let fits = match next {
                Item::Entry(id, urgency) => {
                    let (id, urgency) = (*id, *urgency);
                    let en = self.tables.get_mut(id);
                    let Some((u, en)) = en.and_then(|en| Some((i.present_update(en, urgency)?, en))) else {
                        i.queue.pop(target);
                        continue;
                    };
                    let fits = w.push_update(&u);
                    if fits {
                        if en.valid != Validity::Dummy {
                            en.note_sent(en.router_id != self.router_id, core.now() + source_expiry);
                        }
                        if let Urgency::Urgent(n) = urgency {
                            urgent_entry = Some((id, n));
                        }
                    }
                    fits
                }
                Item::Request(id, router_id) => {
                    let en = self.tables.get(*id);
                    let r = en.and_then(|en| en.requests.iter().find(|r| r.router_id == *router_id).map(|r| (en, r)));
                    let Some((en, r)) = r else {
                        i.queue.pop(target);
                        continue;
                    };
                    w.push(&r.message(&en.addr))
                }
                Item::Message(m) => {
                    // The time spent in the queue must not be measured.
                    if let Message::Hello { timestamp: Some(t), .. } = &mut **m {
                        *t = clock(Btime::now_mono());
                    }
                    w.push(m)
                }
            };
            if !fits && !w.is_empty() {
                break;
            }
            i.queue.pop(target);
            if !fits {
                log_rl_msg(
                    &mut self.log_pkt,
                    Level::Warn,
                    format_args!(
                        "{}: Too long message for {to} on {} was dropped",
                        core.protos[self.id].name, i.iface.name
                    ),
                );
                break;
            }
            if let Some((id, n)) = urgent_entry {
                urgent.push(id);
                repetitions = n;
            }
        }
        if w.is_empty() {
            self.buf = w.finish();
            return None;
        }

        // The last repetition does not need an acknowledgment.
        let is_guarded = |i: &BabelIface| {
            i.pending.len() < MAX_PENDING && i.pending.iter().map(|p| p.waiting.len()).sum::<usize>() < MAX_WAITING
        };
        if !urgent.is_empty() && repetitions < MAX_REPETITIONS && is_guarded(i) {
            let is_reachable = |n: &BabelNeighbor| n.is_heard() && n.txcost < INFINITY;
            let mut waiting = i.neighbors.clone();
            waiting.retain(|n| {
                self.neighbors.get(*n).is_some_and(|n| is_reachable(n) && target.is_none_or(|a| a == n.addr))
            });
            waiting.shrink_to_fit();
            if !waiting.is_empty() {
                i.ack_nonce = i.ack_nonce.wrapping_add(1);
                w.extend_limit(ACK_REQUEST_LENGTH);
                w.push(&Message::AckRequest { nonce: i.ack_nonce, interval: ACK_INTERVAL });
                let expires = core.now() + ACK_INTERVAL * (2 << repetitions);
                i.pending.push(PendingAck {
                    nonce: i.ack_nonce,
                    entries: urgent,
                    waiting,
                    repetitions,
                    expires,
                });
            }
        }

        if !i.cf.has_auth() {
            return Some(w.finish());
        }
        w.append(|b| i.counter.add_to(b));
        let mut pkt = w.finish();
        let header = PseudoHeader::new(i.local, i.cf.port, to, i.cf.port);
        if !auth::sign(&i.cf, &mut pkt, &header, core.now_real()) {
            log_rl_msg(
                &mut self.log_pkt,
                Level::Warn,
                format_args!(
                    "{}: No key valid for authentication on {}",
                    core.protos[self.id].name, i.iface.name
                ),
            );
        }
        Some(pkt)
    }

    // Messages

    /// `babel_send_hello`
    pub(crate) fn send_hello(&mut self, core: &mut Core, id: IfaceId, interval: Option<Btime>) {
        if !self.may_answer_to_all(id) {
            // The kernel takes nothing for a long time.
            self.ifaces[id].queue.remove_hellos();
        }
        let i = &mut self.ifaces[id];
        let (seqno, interval) = (i.hello_seqno, interval.unwrap_or(i.cf.hello_interval));
        i.hello_seqno = seqno.next();
        // The time is known when it is sent.
        let timestamp = i.cf.send_timestamps.then_some(0);
        trace!(
            core,
            self.id,
            D_PACKETS,
            "Sending hello on {} with seqno {} interval {interval}",
            i.iface.name,
            seqno.0
        );
        self.enqueue(core, id, Message::Hello { is_unicast: false, seqno, interval, timestamp });

        for n in self.ifaces[id].neighbors.clone() {
            let Some(r) = self.neighbors.get_mut(n).filter(|n| n.is_heard()) else { continue };
            r.ihu_countdown -= 1;
            if r.wants_ihu() {
                let m = self.make_ihu(core, id, n);
                m.into_iter().for_each(|m| self.enqueue(core, id, m));
            }
        }
    }
    fn make_ihu(&mut self, core: &Core, id: IfaceId, to: NeighborId) -> Option<Message> {
        let n = self.neighbors.get_mut(to)?;
        let i = &self.ifaces[id];
        (n.ihu_countdown, n.last_ihu) = (IHU_INTERVAL_FACTOR, core.now());
        let interval = i.cf.ihu_interval;
        trace!(
            core,
            self.id,
            D_PACKETS,
            "Sending IHU for {} with rxcost {} interval {interval}",
            n.addr,
            n.rxcost
        );
        Some(i.ihu(n))
    }
    /// `babel_send_ihu`
    pub(crate) fn send_ihu(&mut self, core: &mut Core, id: IfaceId, to: NeighborId) {
        if let Some(m) = self.make_ihu(core, id, to) {
            self.answer(core, id, self.neighbors[to].addr, m);
        }
    }

    /// `babel_send_ack`
    pub(crate) fn send_ack(&mut self, core: &mut Core, id: IfaceId, to: IpAddr, nonce: u16) {
        trace!(core, self.id, D_PACKETS, "Sending ACK to {to} with nonce {nonce}");
        self.answer(core, id, to, Message::Ack { nonce });
    }
    pub(crate) fn send_challenge_request(
        &mut self,
        core: &mut Core,
        id: IfaceId,
        to: IpAddr,
        nonce: Vec<u8>,
    ) {
        let name = &self.ifaces[id].iface.name;
        trace!(core, self.id, D_PACKETS, "Sending challenge request to {to} on {name}");
        self.answer(core, id, to, Message::ChallengeRequest(nonce));
    }
    pub(crate) fn send_challenge_reply(&mut self, core: &mut Core, id: IfaceId, to: IpAddr, nonce: Vec<u8>) {
        let name = &self.ifaces[id].iface.name;
        trace!(core, self.id, D_PACKETS, "Sending challenge reply to {to} on {name}");
        self.answer(core, id, to, Message::ChallengeReply(nonce));
    }

    pub(crate) fn send_route_request(&mut self, core: &mut Core, net: &NetAddr, to: NeighborId) {
        let Some(n) = self.neighbors.get(to) else { return };
        let (id, addr) = (n.iface, n.addr);
        trace!(core, self.id, D_PACKETS, "Sending route request for {net} to {addr}");
        self.enqueue_unicast(core, id, addr, Message::RouteRequest(Some(net.clone())));
    }
    pub(crate) fn send_wildcard_request(&mut self, core: &mut Core, id: IfaceId) {
        let name = &self.ifaces[id].iface.name;
        trace!(core, self.id, D_PACKETS, "Sending wildcard route request on {name}");
        self.enqueue(core, id, Message::RouteRequest(None));
    }
    /// Ask one neighbor for all routes.
    pub(crate) fn request_table(&mut self, core: &mut Core, id: IfaceId, to: IpAddr) {
        trace!(core, self.id, D_PACKETS, "Sending wildcard route request to {to}");
        self.answer(core, id, to, Message::RouteRequest(None));
    }
    /// Send a request to one neighbor or to all of them. In the second case, it has to be in
    /// the list of the entry (`babel_send_seqno_request`).
    pub(crate) fn send_seqno_request(
        &mut self,
        core: &mut Core,
        entry: EntryId,
        net: &NetAddr,
        r: &Request,
        to: Option<NeighborId>,
    ) {
        let (router_id, seqno) = (RouterId64(r.router_id), r.seqno);
        if let Some(to) = to {
            let Some(n) = self.neighbors.get(to) else { return };
            let (id, addr) = (n.iface, n.addr);
            let name = &self.ifaces[id].iface.name;
            trace!(
                core,
                self.id,
                D_PACKETS,
                "Sending seqno request for {net} router-id {router_id} seqno {} to {addr} on {name}",
                seqno.0
            );
            // It is caused by a packet: an update which is not feasible or a request of another
            // neighbor.
            self.answer(core, id, addr, r.message(net));
        } else {
            trace!(
                core,
                self.id,
                D_PACKETS,
                "Sending broadcast seqno request for {net} router-id {router_id} seqno {}",
                seqno.0
            );
            // It is repeated later when nobody answers.
            let max = self.max_multicast();
            for id in &self.iface_order {
                let i = &mut self.ifaces[*id];
                if i.is_up && i.queue.multicast.len() < max {
                    i.queue.multicast.push_back(Item::Request(entry, r.router_id));
                    schedule(core, i);
                }
            }
        }
    }

    // Updates

    /// Queue updates for all entries changed since the time. Entries with an
    /// important change since `urgent` have to be acknowledged
    /// (`babel_send_update`).
    pub(crate) fn send_update(&mut self, core: &mut Core, id: IfaceId, since: Btime, urgent: Option<Btime>) {
        if std::mem::take(&mut self.increase_seqno) {
            self.update_seqno = self.update_seqno.next();
        }
        let (now, max) = (core.now(), self.max_multicast());
        let i = &mut self.ifaces[id];
        if !i.is_up {
            return;
        }
        // Changes replace the previous ones when the kernel did not take them for a long time.
        let is_long = i.queue.multicast.len() >= max;
        let since = if is_long { Btime::ZERO } else { since };
        if since.is_zero() {
            i.queue.remove_updates();
        }
        for (entry, en) in self.tables.iter_mut().filter(|(_, en)| en.valid != Validity::Dummy) {
            // Our own number may have changed.
            let is_own = en.router_id == self.router_id;
            if is_own && self.update_seqno.is_newer(en.seqno) {
                (en.seqno, en.updated) = (self.update_seqno, now);
            }
            if en.updated < since {
                continue;
            }
            trace!(
                core,
                self.id,
                D_PACKETS,
                "Sending update for {} router-id {} seqno {} metric {}",
                en.addr,
                RouterId64(en.router_id),
                en.seqno.0,
                en.metric
            );
            let is_urgent = urgent.is_some_and(|t| en.urgent >= t);
            let urgency = if is_urgent { Urgency::Urgent(0) } else { Urgency::Normal };
            i.queue.multicast.push_back(Item::Entry(entry, urgency));
        }
        schedule(core, i);
    }
    /// Send urgent updates again to neighbors which have not acknowledged them.
    pub(crate) fn repeat_urgent(&mut self, core: &mut Core, id: IfaceId) {
        let now = core.now();
        let i = &mut self.ifaces[id];
        let (expired, pending) = std::mem::take(&mut i.pending).into_iter().partition(|p| p.expires <= now);
        i.pending = pending;
        let expired: Vec<PendingAck> = expired;
        for p in &expired {
            let item = |id: &EntryId| Item::Entry(*id, Urgency::Urgent(p.repetitions + 1));
            let addrs: Vec<_> = p.waiting.iter().filter_map(|n| Some(self.neighbors.get(*n)?.addr)).collect();
            if addrs.len() > MAX_ADDRESSEES {
                trace!(core, self.id, D_PACKETS, "Repeating urgent updates to {} neighbors", addrs.len());
                i.queue.multicast.extend(p.entries.iter().map(item));
                continue;
            }
            for addr in addrs {
                trace!(core, self.id, D_PACKETS, "Repeating urgent updates to {addr}");
                i.queue.unicast.extend(p.entries.iter().map(|id| (addr, item(id))));
            }
        }
        schedule(core, i);
    }
    /// `babel_send_retraction`
    pub(crate) fn send_retraction(&mut self, core: &mut Core, id: IfaceId, net: &NetAddr) {
        let seqno = self.update_seqno;
        trace!(core, self.id, D_PACKETS, "Sending retraction for {net} seqno {}", seqno.0);
        let m = self.ifaces[id].retraction(Some(net.clone()), seqno);
        self.enqueue(core, id, m);
    }
    /// Tell neighbors that no older route of ours exists
    /// (`babel_send_wildcard_retraction`).
    pub(crate) fn send_wildcard_retraction(&mut self, core: &mut Core, id: IfaceId) {
        let i = &self.ifaces[id];
        trace!(core, self.id, D_PACKETS, "Sending wildcard retraction on {}", i.iface.name);
        let m = i.retraction(None, self.update_seqno);
        self.enqueue(core, id, m);
    }
}

/// Send the queue soon, together with messages created meanwhile.
fn schedule(core: &mut Core, i: &BabelIface) {
    let is_ready = i.sock.is_some() && !i.queue.is_blocked && !i.queue.is_empty();
    if is_ready && !core.event_active(i.send_event) {
        core.event_schedule(i.send_event);
    }
}

#[cfg(test)]
impl Babel {
    /// Packets which would be sent now.
    pub(crate) fn take_packets(&mut self, core: &mut Core, id: IfaceId) -> Vec<(Option<IpAddr>, Vec<u8>)> {
        let mut packets = vec![];
        while self.ifaces.get(id).is_some_and(|i| !i.queue.is_empty()) {
            let target = self.ifaces[id].queue.next_target();
            let to = target.unwrap_or(IP6_BABEL_ROUTERS.into());
            packets.extend(self.next_packet(core, id, target, to).map(|p| (target, p)));
        }
        self.watch_pending(core, id);
        packets
    }
}
