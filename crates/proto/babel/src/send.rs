//! Queue of messages and their sending.

use crate::auth::{self, PseudoHeader};
use crate::config::{HOLD_TIME_FACTOR, IHU_INTERVAL_FACTOR};
use crate::iface::{random_time, BabelIface, IfaceId, IP6_BABEL_ROUTERS};
use crate::neighbor::{clock, BabelNeighbor, NeighborId};
use crate::packet::{Message, Seqno, Update, Writer, INFINITY, MAX_INTERVAL};
use crate::table::{round_up, Entry, EntryId, Request, Validity, SOURCE_EXPIRY};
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

/// Messages wait for a random time up to this one, so that routers which have received
/// something at once do not answer at once (RFC 8966, section 3.1).
const SEND_JITTER: Btime = Btime::millis(10);
/// There are gaps between packets, as neighbors or the link may be slow. Packets of all interfaces
/// are sent at multiples of this time, because each waking costs more than a packet when there are many of
/// them.
const PACKET_GAP: Btime = Btime::millis(1);
/// So many of them in a long queue, which is sent in larger portions then. Otherwise a large
/// table would take seconds, and urgent messages would wait behind it.
const MAX_GAPS: usize = 50;
/// Usually, messages do not wait longer than this in the queue, because of all of the above.
pub const QUEUE_DELAY: Btime = Btime::millis(60);
/// Usual number of updates in a packet, or less.
const PACKED_UPDATES: usize = 32;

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
    /// No, but it is an answer to a request, so something has to be sent. It is not repeated.
    Wanted,
    /// Yes. It was repeated so many times already.
    Urgent(u32),
}

/// What neighbors on a link hear about an entry.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Offer {
    /// Its state.
    Open,
    /// Nothing, and they do not have any route of ours.
    Silent,
    /// They got the route, but it is hidden by the split horizon now, or it was lost.
    Withdrawn,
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
    /// Number of packets sent without a gap, until the queue is empty.
    portion: usize,
    next_packet: Btime,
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
    /// How many packets are sent now.
    pub fn next_portion(&mut self) -> usize {
        let packets = self.unicast.len() + self.multicast.len() / PACKED_UPDATES;
        self.portion = self.portion.max(1 + packets / MAX_GAPS);
        self.portion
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
    /// Remove updates which are replaced by a complete update, with urgent ones when the queue
    /// is too long. Retractions of networks which are not there have to stay, somebody has asked
    /// for them.
    fn remove_updates(&mut self, with_urgent: bool) {
        let is_kept = |u: Urgency| !with_urgent && u != Urgency::Normal;
        self.multicast.retain(|i| !matches!(i, Item::Entry(_, u) if !is_kept(*u)));
    }
    /// A hello which was not sent yet, and its place. Another one could be in the same packet, so both
    /// would be lost at once (RFC 8966, section 4.6.5).
    fn waiting_hello(&mut self) -> Option<(usize, &mut Message)> {
        self.multicast.iter_mut().enumerate().find_map(|(k, i)| match i {
            Item::Message(m) if matches!(**m, Message::Hello { .. }) => Some((k, &mut **m)),
            _ => None,
        })
    }
    /// Remove hellos, and IHU messages, which are repeated soon.
    fn remove_hellos(&mut self) {
        let is_regular = |m: &Message| matches!(m, Message::Hello { .. } | Message::Ihu { .. });
        self.multicast.retain(|i| !matches!(i, Item::Message(m) if is_regular(m)));
    }
}

/// Split horizon of an interface (RFC 8966, section 3.7.4).
struct Horizon {
    is_used: bool,
    id: IfaceId,
    own_id: u64,
}

impl Horizon {
    fn new(i: &BabelIface, id: IfaceId, own_id: u64) -> Horizon {
        Horizon { is_used: i.has_split_horizon(), id, own_id }
    }
    /// The route in the entry is ours, or the selected one.
    #[inline]
    fn offer(&self, i: &BabelIface, id: EntryId, en: &Entry) -> Offer {
        // Some routers cannot use an IPv4 route with an IPv6 next hop, but they can use us (RFC 9229,
        // section 5).
        let is_for_everybody =
            || i.next_hop(&en.addr).is_ip6() || en.selected_route().is_some_and(|r| r.next_hop.is_ip4());
        let is_from_here = en.link == self.id && en.router_id != self.own_id;
        if !self.is_used || en.metric < INFINITY && !(is_from_here && is_for_everybody()) {
            Offer::Open
        } else if i.told.contains(id) {
            Offer::Withdrawn
        } else {
            Offer::Silent
        }
    }
}

/// Entries which were changed since a time. All interfaces send the same changes at once, so they are
/// looked for just once. It is forgotten when something else changes.
#[derive(Default)]
pub struct Changes {
    since: Btime,
    entries: Vec<EntryId>,
}

/// Urgent updates sent in one packet.
pub struct PendingAck {
    nonce: u16,
    entries: Vec<EntryId>,
    /// Those which nobody on the link uses when all have acknowledged it.
    retracted: Vec<EntryId>,
    sent: Btime,
    /// Neighbors which have not acknowledged it yet.
    waiting: Vec<NeighborId>,
    repetitions: u32,
    /// Time of the next repetition.
    pub expires: Btime,
}

impl BabelIface {
    /// Update about an entry, `None` when the next hop is not known.
    #[inline]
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
    #[inline]
    fn present_update(&self, en: &Entry, offer: Offer, urgency: Urgency) -> Option<Update> {
        match (en.valid, urgency, offer) {
            (Validity::Dummy, Urgency::Normal, _) => None,
            (Validity::Dummy, ..) => Some(self.retraction(Some(en.addr.clone()), en.seqno)),
            (_, Urgency::Wanted, _) => {
                let u = self.update(en).unwrap_or_else(|| self.retraction(Some(en.addr.clone()), en.seqno));
                // The next one is sent when somebody asks again, otherwise it was not needed.
                let interval = if offer == Offer::Open { u.interval } else { MAX_INTERVAL };
                Some(Update { interval, ..u })
            }
            (_, _, Offer::Open) => self.update(en),
            (_, Urgency::Normal | Urgency::Urgent(0), Offer::Silent) => None,
            _ => Some(self.retraction(Some(en.addr.clone()), en.seqno)),
        }
    }
    /// A retraction is an update with the infinite metric.
    fn retraction(&self, net: Option<NetAddr>, seqno: Seqno) -> Update {
        let next_hop = net.as_ref().map_or(IpAddr::NONE, |n| self.next_hop(n));
        let interval = self.cf.update_interval;
        Update { net, interval, seqno, metric: INFINITY, router_id: 0, next_hop }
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
    /// A neighbor has received a packet.
    pub(crate) fn acknowledge(&mut self, core: &mut Core, id: IfaceId, nonce: u16, by: NeighborId) {
        let BabelIface { pending, told, .. } = &mut self.ifaces[id];
        let mut is_retracted = false;
        for p in pending.iter_mut().filter(|p| p.nonce == nonce) {
            p.waiting.retain(|n| *n != by);
            if !p.waiting.is_empty() {
                continue;
            }
            // Some may have been advertised again since then.
            let is_old = |e: &EntryId| self.tables.get(*e).is_none_or(|en| en.updated < p.sent);
            for e in p.retracted.drain(..).filter(is_old) {
                told.remove(e);
                is_retracted = true;
            }
        }
        pending.retain(|p| !p.waiting.is_empty());
        if is_retracted {
            // Perhaps an unreachable route is not needed any more.
            self.check_at(core, core.now());
        }
    }

    // Queue

    /// Something is waiting which has to be sent within the time, so it may not wait for others.
    pub(crate) fn hurry(&mut self, core: &mut Core, id: IfaceId, within: Btime) {
        let i = &self.ifaces[id];
        if within < SEND_JITTER * 4 && core.timer_active(i.send_timer) {
            core.timer_set(i.send_timer, core.now());
        }
    }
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

    /// Send a part of the queue, and the rest after a gap (`babel_send_queue`).
    pub(crate) fn send_queue(&mut self, core: &mut Core, id: IfaceId) {
        if let Some(i) = self.ifaces.get_mut(id) {
            let portion = i.queue.next_portion();
            self.send_portion(core, id, portion);
        }
    }
    /// Send everything now.
    pub(crate) fn flush_queue(&mut self, core: &mut Core, id: IfaceId) {
        self.send_portion(core, id, usize::MAX);
    }
    fn send_portion(&mut self, core: &mut Core, id: IfaceId, count: usize) {
        let Some(i) = self.ifaces.get(id) else { return };
        let was_large = i.queue.is_large();
        self.send_packets(core, id, count);
        let i = &mut self.ifaces[id];
        i.queue.next_packet = core.now() + PACKET_GAP / 2;
        if i.queue.is_empty() {
            i.queue.portion = 0;
        }
        schedule(core, i);
        if was_large && !self.ifaces[id].queue.is_large() {
            core.many_released(usize::MAX);
        }
        self.watch_pending(core, id);
    }
    fn send_packets(&mut self, core: &mut Core, id: IfaceId, count: usize) {
        for _ in 0..count {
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
        let horizon = Horizon::new(i, id, self.router_id);
        let limit = i.body_limit.saturating_sub(ACK_REQUEST_LENGTH);
        let mut w = Writer::new(std::mem::take(&mut self.buf), limit, i.local);
        let (mut urgent, mut retracted, mut repetitions) = (vec![], vec![], 0);
        while let Some(next) = i.queue.front(target) {
            let mut urgent_entry = None;
            let fits = match next {
                Item::Entry(id, urgency) => {
                    let (id, urgency) = (*id, *urgency);
                    let update = self.tables.get_mut(id).and_then(|en| {
                        let offer = horizon.offer(i, id, en);
                        Some((i.present_update(en, offer, urgency)?, en))
                    });
                    let Some((u, en)) = update else {
                        i.queue.pop(target);
                        continue;
                    };
                    let fits = w.push_update(&u);
                    if fits {
                        // Not when it is hidden
                        let is_real = en.valid != Validity::Dummy && en.metric == u.metric;
                        if is_real {
                            // Neighbors may use an update nearly for this time without another one.
                            let expiry = SOURCE_EXPIRY.max(u.interval * HOLD_TIME_FACTOR);
                            en.note_sent(en.router_id != self.router_id, core.now() + expiry);
                        }
                        let is_retraction = u.metric == INFINITY;
                        if !is_retraction {
                            i.told.insert(id);
                        }
                        if let Urgency::Urgent(n) = urgency {
                            urgent_entry = Some((id, n, is_retraction));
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
            if let Some((id, n, is_retraction)) = urgent_entry {
                urgent.push(id);
                repetitions = n;
                // Nobody uses the route when all of them have acknowledged this packet.
                if is_retraction && target.is_none() {
                    retracted.push(id);
                }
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
            if waiting.len() < i.neighbors.len() {
                retracted.clear();
            } else if waiting.is_empty() {
                retracted.drain(..).for_each(|e| i.told.remove(e));
            }
            if !waiting.is_empty() {
                i.ack_nonce = i.ack_nonce.wrapping_add(1);
                w.extend_limit(ACK_REQUEST_LENGTH);
                w.push(&Message::AckRequest { nonce: i.ack_nonce, interval: ACK_INTERVAL });
                let expires = core.now() + ACK_INTERVAL * (2 << repetitions);
                i.pending.push(PendingAck {
                    nonce: i.ack_nonce,
                    entries: urgent,
                    retracted,
                    sent: core.now(),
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
        let interval = interval.unwrap_or(i.cf.hello_interval);
        let mut place = None;
        if let Some((k, Message::Hello { interval: waiting, .. })) = i.queue.waiting_hello() {
            *waiting = interval;
            place = Some(k + 1);
        } else {
            let seqno = i.hello_seqno;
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
        }

        for n in self.ifaces[id].neighbors.clone() {
            let Some(r) = self.neighbors.get_mut(n).filter(|n| n.is_heard()) else { continue };
            r.ihu_countdown -= 1;
            // An IHU may be lost as well, so there is one with each hello then (appendix B).
            if r.wants_ihu() || r.is_lossy() {
                let Some(m) = self.make_ihu(core, id, n) else { continue };
                match place {
                    None => self.enqueue(core, id, m),
                    // Its timestamps are useful just in the packet with the hello.
                    Some(k) => self.ifaces[id].queue.multicast.insert(k, Item::Message(Box::new(m))),
                }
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

    /// Does an update about an entry go to all neighbors on a link?
    pub(crate) fn is_advertised(&self, id: IfaceId, entry: EntryId) -> bool {
        let (i, en) = (&self.ifaces[id], self.tables.get(entry));
        let horizon = Horizon::new(i, id, self.router_id);
        en.is_some_and(|en| horizon.offer(i, entry, en) == Offer::Open && !i.next_hop(&en.addr).is_zero())
    }
    /// Answer to a neighbor by an update about an entry.
    pub(crate) fn send_entry(&mut self, core: &mut Core, id: IfaceId, to: IpAddr, entry: EntryId) {
        let i = &mut self.ifaces[id];
        if i.is_up && i.queue.unicast.len() < MAX_ANSWERS {
            i.queue.unicast.push_back((to, Item::Entry(entry, Urgency::Wanted)));
            schedule(core, i);
        }
    }
    /// Queue updates for all entries changed since the time. Entries with an
    /// important change since `urgent` have to be acknowledged
    /// (`babel_send_update`).
    pub(crate) fn send_update(&mut self, core: &mut Core, id: IfaceId, since: Btime, urgent: Option<Btime>) {
        if std::mem::take(&mut self.increase_seqno) {
            // That is not a reason for updates, unless somebody has asked for it (section 3.7.2).
            self.update_seqno = self.update_seqno.next();
            let own = self.tables.iter_mut().filter(|(_, en)| en.router_id == self.router_id);
            own.for_each(|(_, en)| en.seqno = self.update_seqno);
        }
        let max = self.max_multicast();
        let i = &mut self.ifaces[id];
        if !i.is_up {
            return;
        }
        // Changes replace the previous ones when the kernel did not take them for a long time.
        let is_long = i.queue.multicast.len() >= max;
        let since = if is_long { Btime::ZERO } else { since };
        if since.is_zero() {
            i.queue.remove_updates(is_long);
        }
        let mut changes = std::mem::take(&mut self.changes);
        if changes.since != since || since.is_zero() {
            let is_changed = |en: &Entry| en.valid != Validity::Dummy && en.updated >= since;
            let entries = self.tables.iter_mut().filter(|(_, en)| is_changed(en)).map(|(id, _)| id);
            changes = Changes { since, entries: entries.collect() };
        }
        let horizon = Horizon::new(i, id, self.router_id);
        for &entry in &changes.entries {
            let Some(en) = self.tables.get(entry).filter(|en| en.valid != Validity::Dummy) else { continue };
            let is_urgent = urgent.is_some_and(|t| en.urgent >= t);
            let metric = match horizon.offer(i, entry, en) {
                Offer::Open => en.metric,
                // It was advertised only because somebody asked for it, unless there was a change now.
                Offer::Withdrawn if !is_urgent && en.metric < INFINITY => continue,
                Offer::Withdrawn => INFINITY,
                Offer::Silent => continue,
            };
            trace!(
                core,
                self.id,
                D_PACKETS,
                "Sending update for {} router-id {} seqno {} metric {}",
                en.addr,
                RouterId64(en.router_id),
                en.seqno.0,
                metric
            );
            let urgency = if is_urgent { Urgency::Urgent(0) } else { Urgency::Normal };
            i.queue.multicast.push_back(Item::Entry(entry, urgency));
        }
        if !since.is_zero() {
            self.changes = changes;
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
        let u = self.ifaces[id].retraction(Some(net.clone()), seqno);
        self.enqueue(core, id, Message::Update(u));
    }
    /// Tell neighbors that no older route of ours exists
    /// (`babel_send_wildcard_retraction`).
    pub(crate) fn send_wildcard_retraction(&mut self, core: &mut Core, id: IfaceId) {
        let i = &self.ifaces[id];
        trace!(core, self.id, D_PACKETS, "Sending wildcard retraction on {}", i.iface.name);
        let u = i.retraction(None, self.update_seqno);
        self.enqueue(core, id, Message::Update(u));
    }
}

/// Send the queue soon, together with messages created meanwhile.
fn schedule(core: &mut Core, i: &BabelIface) {
    let is_ready = i.sock.is_some() && !i.queue.is_blocked && !i.queue.is_empty();
    if is_ready && !core.timer_active(i.send_timer) {
        // Messages in the middle of a queue have waited already.
        let max = if i.queue.portion > 0 { Btime::ZERO } else { SEND_JITTER.min(i.cf.hello_interval / 10) };
        let jitter = random_time(max);
        core.timer_set(i.send_timer, round_up(i.queue.next_packet.max(core.now() + jitter), PACKET_GAP));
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
