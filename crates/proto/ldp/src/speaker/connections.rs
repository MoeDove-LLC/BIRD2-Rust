//! Neighbors: their Hellos, who connects to whom, and what remains when a session ends.

use super::messages::COMPLETE_TIME;
use super::*;
use crate::discovery::{read_hello, Arrival};
use crate::session::Step;

/// Before a new attempt after a connection was lost or not possible.
const RECONNECT: Btime = Btime::secs(1);
/// How long an attempt waits for an answer. It is doubled each time until it has the second value. At the
/// beginning, one of two routers often has no route to the other one yet, and the kernel would ask only
/// once in a second.
const MIN_PATIENCE: Btime = Btime::millis(250);
const MAX_PATIENCE: Btime = Btime::secs(2);
/// So many attempts without an answer, which take 8 s, are worth a message.
const SILENCE: u32 = 6;
/// The same after a session was refused. It is doubled each time until it has the second value (RFC
/// 5036 2.5.3).
const MIN_BACKOFF: Btime = Btime::secs(15);
const MAX_BACKOFF: Btime = Btime::secs(120);
/// How long somebody without an adjacency may wait for one. A refusal would cost it the time above.
/// FRR has the same. After our start, connections of all neighbors can come before their Hellos.
const STRANGER_TIME: Btime = Btime::secs(5);
const MAX_STRANGERS: usize = 256;
/// So long after the end of a session, or the first Hello, a neighbor may close our connections because it still has
/// the old one. It did not hear about its end when the link had failed. A neighbor which is just restarted closes those which
/// come a moment too early.
const OLD_SESSION_TIME: Btime = Btime::secs(30);
/// So much may wait for a neighbor which sends a lot but does not read, in octets of answers and
/// in requests. The latter also wait for releases of old labels.
const MAX_WAITING: usize = 1 << 20;
const MAX_REQUESTS: usize = 1 << 16;

/// Hellos and adjacencies.
impl Speaker {
    pub(super) fn set_sender(&mut self, now: Btime, place: Place, times: Option<HelloTimes>) {
        for router in self.discovery.set_sender(now, place, times) {
            self.adjacency_lost(now, place, router, Cause::NoLink);
        }
        if let (Place::Link(iface), None) = (place, times) {
            self.leave_link(iface);
            self.acquaintances.forget(iface);
        }
        // Those which are there still, perhaps after `interface_down`
        for router in self.discovery.at(place).map(|(router, _)| router).collect::<Vec<_>>() {
            if let Some(n) = self.neighbors.find(router) {
                self.refresh_links(n);
            }
        }
    }
    /// An interface has no address at present, or no carrier. Its neighbors have time to come back, as if just their
    /// Hellos were lost: the end of a session can hardly be told to the other side, and when that is the active one, it
    /// would wait for minutes. The other way round, it may have noticed the lost carrier and ended the session itself. The
    /// passive side does not need to know that, as it gets another connection, but the active one has to begin again.
    pub fn interface_down(&mut self, now: Btime, iface: u32, has_carrier: bool) {
        let place = Place::Link(iface);
        self.discovery.suspend(now, place);
        self.leave_link(iface);
        let has_noticed = |router: &u32| {
            let neighbor = self.neighbors.find(*router).and_then(|n| self.neighbors.get(n));
            !has_carrier && neighbor.is_none_or(|n| self.is_active(n))
        };
        for router in self.discovery.at(place).map(|(r, _)| r).filter(has_noticed).collect::<Vec<_>>() {
            self.discovery.remove(place, router);
            self.adjacency_lost(now, place, router, Cause::NoLink);
        }
    }
    /// Nobody switches labels there now. Neighbors which restart keep their links without Hellos, but not this one.
    fn leave_link(&mut self, iface: u32) {
        self.neighbors.iter_mut().for_each(|n| n.links.retain(|l| *l != iface));
        self.links_changed = true;
    }
    pub(super) fn send_hello(&mut self, to: Place, hold: u16, is_configured: bool) {
        let targeted = matches!(to, Place::Target(_));
        // The flag makes the neighbor check our segments, too, so one which is allowed to be
        // farther away switches it off for its link.
        let ttl_security = !targeted && self.discovery.at(to).all(|(r, _)| self.options.ttl_security(r));
        let hello = Hello {
            hold,
            targeted,
            request: targeted && is_configured,
            ttl_security,
            transport: Some(self.options.transport.to_ip4()),
            transport6: None,
            sequence: Some(self.sequence),
        };
        let data = datagram(LdpId::platform(self.options.router_id), &Body::Hello(hello));
        self.actions.push_back(Action::SendHello { to, data });
    }

    /// Process a datagram from the port of LDP. An error is only interesting for debugging.
    pub fn receive_hello(&mut self, now: Btime, arrival: &Arrival, data: &[u8]) -> Result<(), &'static str> {
        let (router, hello) = read_hello(data, self.options.router_id)?;
        if !self.options.is_allowed(router, hello.transport.map_or(arrival.from, IpAddr::from)) {
            return Err("it has no password in the configuration, and 'password required' is set");
        }
        if hello.transport == Some(self.options.transport.to_ip4()) {
            return Err("it has our own transport address");
        }
        let is_accepted = self.options.accept_targeted.iter().any(|n| n.contains(arrival.from));
        let accepted = is_accepted.then_some(self.options.targeted);
        let heard = self.discovery.receive(now, arrival, router, &hello, accepted)?;
        let n = self.neighbors.find(router).unwrap_or_else(|| {
            self.actions.push_back(Action::Neighbor { router, transport: Some(heard.transport) });
            self.neighbors.add(Neighbor::new(now, router, heard.transport))
        });
        self.stop_if_moved(now, n, heard.transport);
        let Some(neighbor) = self.neighbors.get_mut(n) else { return Ok(()) };
        let is_moved = neighbor.transport != heard.transport && neighbor.conn.is_none();
        let is_reconfigured = neighbor.sequence != heard.sequence;
        neighbor.sequence = heard.sequence;
        neighbor.is_renumbered |= is_reconfigured;
        if is_moved {
            neighbor.transport = heard.transport;
            self.actions.push_back(Action::Neighbor { router, transport: Some(heard.transport) });
        }
        if is_reconfigured {
            // The reason for a refusal may be gone.
            neighbor.refusals = 0;
            // It may be another instance which does not know the session.
            self.probe(router);
        }
        if heard.is_new_address {
            if let Place::Link(iface) = heard.place {
                self.acquaintances.note(iface, arrival.from, true);
            }
            let (place, from) = (heard.place, Some(arrival.from));
            self.actions.push_back(Action::Adjacency { place, router, from });
            self.links_changed = true;
        }
        if heard.is_new || is_moved {
            // An attempt which has to wait after a refusal still waits.
            let at = self.neighbors.get(n).and_then(|neighbor| neighbor.connect_at).unwrap_or(now);
            self.refresh_links(n);
            self.plan_connection(n, at);
            self.connect_if_due(now, n);
            self.introduce_strangers(now, router);
        }
        self.invite(now, n);
        self.follow_hello(now, n, is_reconfigured);
        Ok(())
    }

    /// There is no sense in waiting for a connection to an address which the neighbor has no more. A session
    /// which is open does not depend on it.
    fn stop_if_moved(&mut self, now: Btime, n: u32, transport: IpAddr) {
        let Some(neighbor) = self.neighbors.get(n).filter(|n| n.transport != transport) else { return };
        let Some(id) = neighbor.conn else { return };
        if self.is_connecting(id) {
            self.finish(now, id, Cause::Stopped);
        }
    }

    /// Remove a neighbor of which nothing is left.
    pub(super) fn forget_if_gone(&mut self, n: u32) {
        let Some(neighbor) = self.neighbors.get(n) else { return };
        let router = neighbor.router;
        if neighbor.conn.is_none() && neighbor.stale_until.is_none() && !self.is_present(router) {
            self.neighbors.remove(n);
            self.links_changed = true;
            self.actions.push_back(Action::Neighbor { router, transport: None });
        }
    }
    fn is_present(&self, router: u32) -> bool {
        self.discovery.of(router).next().is_some()
    }

    /// BFD says that a router is not reachable in a place, although its last Hello still counts. With the next
    /// one, it is there again.
    pub fn adjacency_failed(&mut self, now: Btime, place: Place, router: u32) {
        if self.discovery.remove(place, router) {
            self.adjacency_lost(now, place, router, Cause::Sent(Status::HOLD_EXPIRED));
        }
    }
    /// The last adjacency ends the session (RFC 5036 2.5.5).
    pub(super) fn adjacency_lost(&mut self, now: Btime, place: Place, router: u32, why: Cause) {
        self.actions.push_back(Action::Adjacency { place, router, from: None });
        let Some(n) = self.neighbors.find(router) else { return };
        let is_present = self.is_present(router);
        let Some(neighbor) = self.neighbors.get_mut(n) else { return };
        if is_present {
            if neighbor.is_up {
                neighbor.links.retain(|l| Some(*l) != place.link());
            }
            return self.refresh_links(n);
        }
        neighbor.connect_at = None;
        if let Some(conn) = neighbor.conn {
            self.stop_because(now, conn, why);
        }
        self.forget_if_gone(n);
    }
    /// The neighbor is not allowed any more.
    pub(super) fn discovery_lost(&mut self, now: Btime, router: u32) {
        for place in self.discovery.of(router).map(|(place, _)| place).collect::<Vec<_>>() {
            self.discovery.remove(place, router);
            self.adjacency_lost(now, place, router, Cause::Stopped);
        }
    }

    /// Labels are used on links with Hellos. While the neighbor restarts there are none, and the
    /// links stay as they were until everything from before the restart is removed.
    pub(super) fn refresh_links(&mut self, n: u32) {
        let Some(neighbor) = self.neighbors.get(n) else { return };
        let places = self.discovery.of(neighbor.router).map(|(place, _)| place);
        let mut links: Vec<u32> =
            places.filter(|place| self.discovery.is_usable(*place)).filter_map(Place::link).collect();
        if neighbor.stale_until.is_some() {
            links.extend(&neighbor.links);
            links.sort();
            links.dedup();
        }
        if let Some(neighbor) = self.neighbors.get_mut(n) {
            neighbor.links = links;
            self.links_changed = true;
        }
    }
}

impl Neighbor {
    /// How long the next attempt to connect waits for an answer.
    fn patience(&self) -> Btime {
        (MIN_PATIENCE * (1 << self.unanswered.min(8))).min(MAX_PATIENCE)
    }
    /// Is the session up on its side, too? Then its addresses came at once. Not every router has to send them, so
    /// after a while this does not matter.
    fn has_answered(&self) -> bool {
        self.is_up && (!self.addresses.is_empty() || self.complete_by.is_none())
    }
}

/// Opening of connections.
impl Speaker {
    /// The higher address is the active side (RFC 5036 2.5.2).
    pub(super) fn is_active(&self, neighbor: &Neighbor) -> bool {
        self.options.transport.to_ip4() > neighbor.transport.to_ip4()
    }
    pub(super) fn plan_connection(&mut self, n: u32, at: Btime) {
        let can_connect = |neighbor: &Neighbor| {
            neighbor.conn.is_none() && self.is_active(neighbor) && self.is_present(neighbor.router)
        };
        let at = self.neighbors.get(n).is_some_and(can_connect).then_some(at);
        if let Some(neighbor) = self.neighbors.get_mut(n) {
            neighbor.connect_at = at;
        }
    }
    /// We have another configuration, so the reason for a refusal may be gone.
    pub(super) fn forgive(&mut self, now: Btime, n: u32) {
        let Some(neighbor) = self.neighbors.get_mut(n) else { return };
        if std::mem::take(&mut neighbor.refusals) > 0 {
            self.plan_connection(n, now);
            self.connect_if_due(now, n);
        }
    }
    pub(super) fn connect_if_due(&mut self, now: Btime, n: u32) {
        let Some(neighbor) = self.neighbors.get(n) else { return };
        if neighbor.connect_at.is_none_or(|t| t > now) {
            return;
        }
        let (router, to, patience) = (neighbor.router, neighbor.transport, neighbor.patience());
        if neighbor.unanswered == 0 {
            // The other side refuses us when it has not heard our Hello. For other attempts, see `connected`.
            self.discovery.hurry(now, router);
        }
        let session = Session::active(now + patience, self.proposal(), LdpId::platform(router));
        let conn = self.add_conn(session, to);
        let by_ttl = self.is_protected(router);
        self.actions.push_back(Action::Connect { conn, router, to, by_ttl });
        self.bind(now, conn, n);
    }
    /// The route to a neighbor is another one than before: what had no success up to now may have it now, in both
    /// directions. TCP would try it as late again as it has tried it already.
    pub fn way_changed(&mut self, now: Btime, router: u32) {
        let Some(n) = self.neighbors.find(router) else { return };
        let Some(neighbor) = self.neighbors.get(n).filter(|n| !n.has_answered()) else { return };
        if !self.is_active(neighbor) {
            // Another number of our configuration says that there is news, see `follow_hello`. RFC 5036 3.5.2.1 has it
            // for neighbors which wait before they try again.
            self.sequence = next_sequence(now, self.sequence);
        }
        let silent = neighbor.conn.filter(|id| self.is_active(neighbor) && !self.is_connecting(*id));
        if let Some(id) = silent {
            self.finish(now, id, Cause::NoAnswer);
        }
        if let Some(neighbor) = self.neighbors.get_mut(n) {
            neighbor.unanswered = 0;
        }
        self.connect_again(now, n);
    }
    fn is_connecting(&self, id: ConnId) -> bool {
        self.conns.get(&id).is_some_and(|c| c.session.state() == State::Connecting)
    }
    /// A Hello of a neighbor without a session: perhaps it can connect or answer now, as it was restarted or has got a
    /// route to us, and paths through it are gone until the session is back. That counts once after the end of a session
    /// or attempt, since an answer from far away may need longer than the time between Hellos, and again when the number of
    /// its configuration is a new one. It could send new numbers all the time, so there is a pause.
    fn follow_hello(&mut self, now: Btime, n: u32, is_reconfigured: bool) {
        let Some(neighbor) = self.neighbors.get_mut(n) else { return };
        let is_news = is_reconfigured || !neighbor.is_hurried;
        let soonest = neighbor.tried_at + MIN_PATIENCE;
        if neighbor.is_up || !is_news {
            return;
        }
        if soonest > now {
            if is_reconfigured {
                self.end_attempt_at(n, soonest);
            }
            return;
        }
        neighbor.is_hurried = true;
        neighbor.tried_at = now;
        if is_reconfigured {
            neighbor.unanswered = 0;
        }
        self.connect_again(now, n);
    }
    /// The present or last attempt was too early, so the next one follows it soon.
    fn end_attempt_at(&mut self, n: u32, at: Btime) {
        let Some(conn) = self.neighbors.get(n).map(|neighbor| neighbor.conn) else { return };
        match conn.and_then(|id| self.conns.get_mut(&id)) {
            Some(c) if c.session.state() == State::Connecting => c.session.wait_until(at),
            Some(_) => {}
            None => self.plan_connection(n, at),
        }
    }
    /// Begin a new attempt instead of one without an answer. When the other side connects, it gets a Hello for that, see
    /// [`Self::follow_hello`]. A refusal is an answer, so its delay stays.
    fn connect_again(&mut self, now: Btime, n: u32) {
        let Some(neighbor) = self.neighbors.get(n) else { return };
        if !self.is_active(neighbor) {
            if neighbor.conn.is_none() {
                self.discovery.hurry(now, neighbor.router);
            }
            return;
        }
        if neighbor.refusals > 0 || neighbor.conn.is_some_and(|id| !self.is_connecting(id)) {
            return;
        }
        if let Some(id) = neighbor.conn {
            self.conns.remove(&id);
            self.actions.push_back(Action::Close { conn: id, last: vec![] });
        }
        if let Some(neighbor) = self.neighbors.get_mut(n) {
            neighbor.conn = None;
        }
        self.plan_connection(n, now);
        self.connect_if_due(now, n);
    }

    /// An active neighbor without a connection may wait for our next Hello before it connects: it was
    /// started just now, or the last session has ended. FRR does so.
    fn invite(&mut self, now: Btime, n: u32) {
        let Some(neighbor) = self.neighbors.get(n) else { return };
        if neighbor.conn.is_none() && !self.is_active(neighbor) {
            self.discovery.hurry(now + RECONNECT, neighbor.router);
        }
    }
    fn add_conn(&mut self, session: Session, remote: IpAddr) -> ConnId {
        let id = ConnId(self.next_conn);
        self.next_conn += 1;
        let conn =
            Conn { session, neighbor: None, remote, waiting: None, is_writing: false, is_paused: false };
        self.conns.insert(id, conn);
        id
    }
    /// This is the connection to the neighbor.
    fn bind(&mut self, now: Btime, id: ConnId, n: u32) {
        if let Some(conn) = self.conns.get_mut(&id) {
            conn.neighbor = Some(n);
        }
        let Some(neighbor) = self.neighbors.get_mut(n) else { return };
        neighbor.conn = Some(id);
        neighbor.connect_at = None;
        neighbor.tried_at = now;
    }
    /// Do both sides want TTL security (RFC 6720 2.1)?
    fn is_protected(&self, router: u32) -> bool {
        let links = || self.discovery.of(router).filter(|(place, _)| place.link().is_some());
        let does_neighbor = links().next().is_some() && links().all(|(_, a)| a.ttl_security);
        does_neighbor && self.options.ttl_security(router)
    }

    /// Somebody has connected to our transport address. `None` when the connection is to be closed at
    /// once.
    pub fn accept(&mut self, now: Btime, remote: IpAddr) -> Option<ConnId> {
        let strangers = self.conns.iter().filter(|(_, c)| c.neighbor.is_none());
        let (same, others): (Vec<_>, Vec<_>) = strangers.partition(|(_, c)| c.remote == remote);
        let (same, others) = (same.first().map(|(id, _)| **id), others.len());
        // Strangers cannot keep neighbors away.
        let is_known = self.neighbors.iter().any(|n| n.transport == remote);
        if others >= MAX_STRANGERS && !is_known {
            return None;
        }
        if let Some(old) = same {
            self.finish(now, old, Cause::Replaced);
        }
        Some(self.add_conn(Session::passive(now, self.proposal()), remote))
    }
    /// The connection asked for by [`Action::Connect`] is established.
    pub fn connected(&mut self, now: Btime, conn: ConnId) {
        if let Some(c) = self.conns.get_mut(&conn) {
            c.session.connected(now);
        }
        if let Some(n) = self.conns.get(&conn).and_then(|c| c.neighbor) {
            self.repeat_hello(now, n);
        }
    }
    /// A neighbor which has started just now accepts connections, but has not heard our Hello, and perhaps cannot hear one
    /// yet. It does not answer until then, and refuses us after 5 s as a stranger. So it gets one each second.
    pub(super) fn repeat_hello(&mut self, now: Btime, n: u32) {
        let conn = self.neighbors.get(n).and_then(|neighbor| self.conns.get(&neighbor.conn?));
        let is_waiting = conn.is_some_and(|c| c.session.state() == State::OpenSent);
        let Some(neighbor) = self.neighbors.get_mut(n) else { return };
        neighbor.hello_at = is_waiting.then_some(now + RECONNECT);
        if is_waiting {
            self.discovery.hurry(now, neighbor.router);
        }
    }
    /// It could not be established, or the neighbor has closed it.
    pub fn closed(&mut self, now: Btime, conn: ConnId) {
        self.remove(now, conn, Cause::Lost);
    }

    /// Process received data. Returns the number of octets which were used, others have to be
    /// passed again together with new ones. At most a PDU remains, that is 4100 octets, except
    /// after [`Action::Read`].
    pub fn receive(&mut self, now: Btime, conn: ConnId, data: &[u8]) -> usize {
        let mut used = 0;
        loop {
            // After its end, nothing is interesting.
            let Some(c) = self.conns.get_mut(&conn) else { return data.len() };
            if c.is_paused {
                return used;
            }
            match first_pdu(&data[used..], c.session.max_pdu()) {
                Ok(None) => return used,
                Ok(Some((pdu, len))) => {
                    used += len;
                    self.receive_pdu(now, conn, pdu);
                    self.pause_if_congested(conn);
                }
                Err(status) => self.stop(now, conn, status),
            }
        }
    }
    fn receive_pdu(&mut self, now: Btime, id: ConnId, pdu: Pdu<'_>) {
        let sender = pdu.sender;
        let Some(c) = self.conns.get_mut(&id) else { return };
        c.session.heard(now);
        if c.session.peer().is_some_and(|peer| peer != sender) {
            return self.stop(now, id, Status::BAD_LDP_ID);
        }
        for m in pdu {
            let Some(c) = self.conns.get_mut(&id) else { return };
            let step = match m {
                Ok(m @ Message { body: Body::Init(_), .. })
                    if c.neighbor.is_none() && c.waiting.is_none() =>
                {
                    self.introduce(now, id, sender, m);
                    continue;
                }
                Ok(m) => c.session.receive(now, m),
                Err(fault) => c.session.refuse(fault),
            };
            self.take_step(now, id, step);
        }
    }
    fn take_step(&mut self, now: Btime, id: ConnId, step: Step) {
        match step {
            Step::Nothing => {}
            Step::Up => self.session_up(now, id),
            Step::Message(m) => {
                if let Some(n) = self.conns.get(&id).and_then(|c| c.neighbor) {
                    self.process(now, n, m);
                }
            }
            Step::End(cause) => self.finish(now, id, cause),
        }
    }

    /// The passive side gets the first message: find the neighbor by its Hellos.
    fn introduce(&mut self, now: Btime, id: ConnId, sender: LdpId, init: Message) {
        let Some(c) = self.conns.get(&id) else { return };
        let known = if sender.space == 0 { self.neighbors.find(sender.router) } else { None };
        let n = known.filter(|n| {
            self.neighbors.get(*n).is_some_and(|neighbor| {
                neighbor.transport == c.remote
                    && !self.is_active(neighbor)
                    && self.is_present(neighbor.router)
            })
        });
        let is_for_us = matches!(&init.body, Body::Init(i) if i.receiver == self.proposal().id);
        let (true, Some(n)) = (is_for_us, n) else {
            if let Some(c) = self.conns.get_mut(&id).filter(|_| is_for_us) {
                c.waiting = Some((sender, init));
                return c.session.wait_until(now + STRANGER_TIME);
            }
            return self.stop(now, id, Status::NO_HELLO);
        };
        // A neighbor needs a new connection only when it does not know the old one any more.
        if let Some(old) = self.neighbors.get(n).and_then(|neighbor| neighbor.conn) {
            self.finish(now, old, Cause::Replaced);
        }
        self.bind(now, id, n);
        if self.is_protected(sender.router) {
            self.actions.push_back(Action::ProtectByTtl { conn: id });
        }
        if let Some(c) = self.conns.get_mut(&id) {
            c.session.introduce(now, sender);
            let step = c.session.receive(now, init);
            self.take_step(now, id, step);
        }
    }
    /// A Hello with something new about a router has come: it may be waiting.
    fn introduce_strangers(&mut self, now: Btime, router: u32) {
        let is_it = |c: &Conn| c.waiting.as_ref().is_some_and(|(sender, _)| sender.router == router);
        for id in self.conns.iter().filter(|(_, c)| is_it(c)).map(|(id, _)| *id).collect::<Vec<_>>() {
            if let Some((sender, init)) = self.conns.get_mut(&id).and_then(|c| c.waiting.take()) {
                self.introduce(now, id, sender, init);
            }
        }
    }

    fn pause_if_congested(&mut self, id: ConnId) {
        let is_congested = self.is_congested(id);
        if let Some(c) = self.conns.get_mut(&id).filter(|_| is_congested) {
            c.is_paused = true;
            self.actions.push_back(Action::Read { conn: id, on: false });
        }
    }
    pub(super) fn is_congested(&self, id: ConnId) -> bool {
        let Some(c) = self.conns.get(&id) else { return false };
        let requests = c.neighbor.and_then(|n| self.neighbors.get(n)).map_or(0, |n| n.labels.requests());
        c.session.waiting() > MAX_WAITING || requests > MAX_REQUESTS
    }
}

/// Beginning and end of sessions.
impl Speaker {
    pub(super) fn session_timeout(&mut self, now: Btime, id: ConnId) {
        let Some(c) = self.conns.get_mut(&id) else { return };
        if !c.session.is_late(now) {
            return;
        }
        if c.waiting.is_some() {
            self.stop(now, id, Status::NO_HELLO);
        } else if c.session.state() == State::Connecting {
            self.finish(now, id, Cause::NoAnswer);
        } else {
            self.stop(now, id, Status::KEEPALIVE_EXPIRED);
        }
    }

    fn session_up(&mut self, now: Btime, id: ConnId) {
        let Some(c) = self.conns.get(&id) else { return };
        let restart = c.session.restart();
        let Some(n) = c.neighbor else { return };
        let longest = self.options.restart_help.map_or(Btime::ZERO, |(_, recovery)| recovery);
        let Some(neighbor) = self.neighbors.get_mut(n) else { return };
        neighbor.is_up = true;
        neighbor.is_renumbered = false;
        neighbor.since = now;
        neighbor.refusals = 0;
        neighbor.restart = restart;
        neighbor.is_dirty = true;
        neighbor.all_labels = AllLabels::Wanted(None);
        neighbor.complete_by = Some(now + COMPLETE_TIME);
        let router = neighbor.router;
        if neighbor.stale_until.is_some() {
            // How long the neighbor keeps its old labels (RFC 3478 3.3).
            let recovery = restart.map_or(Btime::ZERO, |r| Btime::millis(r.recovery.into()));
            neighbor.stale_until = Some(now + recovery.min(longest));
            if recovery.is_zero() {
                self.end_restart(n);
            }
        }
        self.refresh_links(n);
        self.report(Report::Up { router });
    }

    /// End a session with a status. This is not the way of a neighbor which sends something wrong during the
    /// initialization, although it gets a `SHUTDOWN` for that, too.
    pub(super) fn stop(&mut self, now: Btime, id: ConnId, status: Status) {
        let cause = if status == Status::SHUTDOWN { Cause::Stopped } else { Cause::Sent(status) };
        self.stop_because(now, id, cause);
    }
    /// The neighbor gets the status of a cause, or that of a usual end.
    pub fn stop_because(&mut self, now: Btime, id: ConnId, cause: Cause) {
        if let Some(c) = self.conns.get_mut(&id) {
            let status = if let Cause::Sent(status) = cause { status } else { Status::SHUTDOWN };
            c.session.end(status.into(), None);
            self.finish(now, id, cause);
        }
    }
    /// End all sessions and return all labels, as the instance ends. It would open sessions again after a
    /// second, so nothing but the actions is taken from it after this.
    pub fn shutdown(&mut self, now: Btime) {
        let rest = self.label_rest();
        for id in self.conns.keys().copied().collect::<Vec<_>>() {
            self.stop(now, id, Status::SHUTDOWN);
        }
        for class in std::mem::take(&mut self.db).into_classes() {
            let Some(label) = class.label else { continue };
            if class.has_entry {
                self.actions.push_back(Action::Entry { label, net: class.net, entry: None });
            }
            self.actions.push_back(Action::FreeLabel { label, rest });
        }
    }
    /// End the session with this router and begin a new one, for example with another password. Refusals of
    /// attempts before do not matter any more.
    pub fn restart_session(&mut self, now: Btime, router: u32) {
        let Some(n) = self.neighbors.find(router) else { return };
        if let Some(id) = self.neighbors.get(n).and_then(|neighbor| neighbor.conn) {
            self.stop(now, id, Status::SHUTDOWN);
        }
        self.forgive(now, n);
    }
    /// Close a connection. What the session still has to say was given to it before.
    fn finish(&mut self, now: Btime, id: ConnId, cause: Cause) {
        let Some(c) = self.conns.get_mut(&id) else { return };
        let is_heard = !matches!(cause, Cause::Lost | Cause::NoAnswer | Cause::Replaced);
        let is_open = c.session.state() != State::Connecting;
        let last = if is_heard && is_open { c.session.take(now) } else { vec![] };
        self.actions.push_back(Action::Close { conn: id, last });
        self.remove(now, id, cause);
    }
    fn remove(&mut self, now: Btime, id: ConnId, cause: Cause) {
        let Some(c) = self.conns.remove(&id) else { return };
        let Some(n) = c.neighbor else {
            if let Cause::Sent(status) = cause {
                self.report(Report::Refused { from: c.remote, status });
            }
            return;
        };
        let Some(neighbor) = self.neighbors.get_mut(n) else { return };
        neighbor.conn = None;
        neighbor.last_end = Some(cause);
        let (router, was_up) = (neighbor.router, neighbor.is_up);
        // The neighbor has closed a new connection without a word. It may still have the old session, or it has just ended.
        let is_early_close = cause == Cause::Lost
            && !was_up
            && c.session.state() != State::Connecting
            && now < neighbor.since + OLD_SESSION_TIME;
        let is_refusal = match cause {
            Cause::Sent(s) | Cause::Received(s) => {
                !was_up || ![Status::SHUTDOWN, Status::KEEPALIVE_EXPIRED, Status::HOLD_EXPIRED].contains(&s)
            }
            // Nobody closes a connection during the initialization for no reason.
            Cause::Lost => c.session.state() != State::Connecting && !was_up && !is_early_close,
            Cause::Stopped | Cause::NoLink | Cause::NoAnswer | Cause::Silent | Cause::Replaced => false,
        };
        let patience = neighbor.patience();
        let is_unanswered =
            cause == Cause::NoAnswer || c.session.state() == State::Connecting || is_early_close;
        neighbor.unanswered = if is_unanswered { neighbor.unanswered + 1 } else { 0 };
        neighbor.is_hurried = false;
        let is_early = cause == Cause::NoAnswer && !was_up && neighbor.unanswered < SILENCE;
        // Its next instance has said Hello before we heard about the end of this one.
        let is_end = matches!(cause, Cause::Received(_) | Cause::Lost | Cause::Silent);
        let is_back = was_up && neighbor.is_renumbered && is_end;
        let delay = if is_refusal {
            neighbor.refusals += 1;
            let factor = 1 << (neighbor.refusals - 1).min(8);
            (MIN_BACKOFF * factor).min(MAX_BACKOFF)
        } else if cause == Cause::NoAnswer {
            // It has waited already.
            Btime::ZERO
        } else if is_early_close {
            patience
        } else {
            RECONNECT
        };
        if was_up {
            self.session_down(now, n, cause);
        }
        self.plan_connection(n, now + delay);
        self.invite(now, n);
        let delay = self.neighbors.get(n).and_then(|n| n.connect_at).map(|_| delay);
        if !is_early {
            self.report(Report::Down { router, cause, was_up, delay });
        }
        if is_back {
            self.connect_again(now, n);
        }
    }

    /// The session has ended. Labels stay when the neighbor has announced that it keeps its entries over a
    /// restart, and when this looks like one (RFC 3478 3.3).
    fn session_down(&mut self, now: Btime, n: u32, cause: Cause) {
        let is_failure = match cause {
            Cause::Lost | Cause::Silent | Cause::Replaced => true,
            Cause::Sent(s) => s == Status::KEEPALIVE_EXPIRED || s == Status::HOLD_EXPIRED,
            Cause::Received(_) | Cause::Stopped | Cause::NoLink | Cause::NoAnswer => false,
        };
        let help = self.options.restart_help;
        let Some((neighbor, db)) = self.neighbor_and_db(n) else { return };
        let reconnect = neighbor.restart.map_or(Btime::ZERO, |r| Btime::millis(r.reconnect.into()));
        let wait = help.filter(|_| is_failure).map_or(Btime::ZERO, |(longest, _)| reconnect.min(longest));
        neighbor.labels.end_session(db);
        neighbor.old_addresses.extend(neighbor.addresses.drain());
        neighbor.labels.make_stale();
        // Everything else begins again with the next session.
        let new = Neighbor::new(now, neighbor.router, neighbor.transport);
        let old = std::mem::replace(neighbor, new);
        neighbor.sequence = old.sequence;
        neighbor.refusals = old.refusals;
        neighbor.tried_at = old.tried_at;
        neighbor.last_end = old.last_end;
        neighbor.links = old.links;
        neighbor.old_addresses = old.old_addresses;
        neighbor.labels = old.labels;
        neighbor.restart = old.restart;
        neighbor.stale_until = Some(now + wait);
        if wait.is_zero() {
            self.end_restart(n);
        }
    }

    /// Remove labels and addresses from before the restart which the neighbor has not
    /// announced again.
    pub(super) fn end_restart(&mut self, n: u32) {
        let Some((neighbor, db)) = self.neighbor_and_db(n) else { return };
        for c in neighbor.labels.stale().collect::<Vec<_>>() {
            neighbor.labels.forget(db, c);
            if db.uses(c, n) {
                db.mark(c);
            }
        }
        for a in neighbor.old_addresses.drain().filter(|a| !neighbor.addresses.contains(a)) {
            db.remove_owner(a, n);
        }
        neighbor.stale_until = None;
        self.refresh_links(n);
    }
    /// The first labels of the neighbor are here.
    pub(super) fn labels_complete(&mut self, n: u32) {
        let Some(neighbor) = self.neighbors.get_mut(n) else { return };
        neighbor.complete_by = None;
        if !std::mem::replace(&mut neighbor.is_complete, true) {
            let (router, was_restarting) = (neighbor.router, neighbor.stale_until.is_some());
            if was_restarting {
                self.end_restart(n);
            }
            self.report(Report::Complete { router });
        }
    }
}
