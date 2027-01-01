//! Received packets and handling of their messages.

use crate::auth::{self, AuthInfo, CounterError, MacError, PseudoHeader};
use crate::config::AuthType;
use crate::iface::IfaceId;
use crate::neighbor::{BabelNeighbor, Contact, NeighborId};
use crate::packet::{split_packet, Body, Fault, HeaderError, Message, Parser, Seqno, Update};
use crate::packet::{HEADER_LENGTH, INFINITY};
use crate::table::{Entry, EntryId, Request, Route, Validity};
use crate::Babel;
use bird_core::channel::ChState;
use bird_core::lib::ip::RouterId64;
use bird_core::log::Level;
use bird_core::prelude::*;

/// A neighbor which asks for all routes is told not more often than this that it is heard.
const GREETING_GAP: Btime = Btime::secs(1);

impl Babel {
    /// `babel_rx_hook`
    pub(crate) fn receive(&mut self, core: &mut Core, id: IfaceId, data: &[u8], info: &RxInfo) {
        let Some(i) = self.ifaces.get(id) else { return };
        // Ignore packets for other interfaces and own packets.
        if info.lifindex != i.iface.index.get() || info.faddr == i.local {
            return;
        }
        let (addr, name) = (info.faddr, i.iface.name.clone());
        let length = data.len();
        let problem = if !addr.is_link_local() {
            Some(("wrong src address", 0))
        } else if info.fport != i.cf.port {
            Some(("wrong src port", info.fport.into()))
        } else if length < HEADER_LENGTH {
            Some(("too short", length))
        } else if info.truncated {
            Some(("truncated", length))
        } else {
            match split_packet(data) {
                Ok(b) => return self.process_packet(core, id, info, data, &b),
                Err(HeaderError::Length(l)) => Some(("length mismatch", l)),
                Err(HeaderError::Strange(magic, version)) => {
                    trace!(
                        core,
                        self.id,
                        D_PACKETS,
                        "Strange packet from {addr} via {name} - magic {magic} version {version}"
                    );
                    None
                }
            }
        };
        if let Some((why, value)) = problem {
            self.log_packet(
                core,
                Level::Remote,
                format_args!("Bad packet from {addr} via {name} - {why} ({value})"),
            );
        }
    }

    /// Read all messages first and then handle them, even if the rest of the
    /// packet is damaged (`babel_process_packet`).
    fn process_packet(&mut self, core: &mut Core, id: IfaceId, info: &RxInfo, pkt: &[u8], b: &Body<'_>) {
        let from = info.faddr;
        let name = self.ifaces[id].iface.name.clone();
        trace!(core, self.id, D_PACKETS, "Packet received from {from} via {name}");
        if !self.check_auth(core, id, info, pkt, b) {
            return;
        }
        let mut parser = Parser::new(from, self.is_sadr());
        let messages = parser.parse(b.body, |f| self.log_fault(core, id, from, f));
        for m in messages {
            self.handle_message(core, id, from, m);
        }
    }
    fn log_fault(&mut self, core: &Core, id: IfaceId, from: IpAddr, f: Fault) {
        let name = self.ifaces[id].iface.name.clone();
        let (ty, pos, why) = match f {
            Fault::Framing(ty, pos) => (ty, pos, "framing"),
            Fault::Parse(ty, pos) => (ty, pos, "parse"),
        };
        self.log_packet(
            core,
            Level::Remote,
            format_args!("Bad TLV from {from} via {name} type {ty} pos {pos} - {why} error"),
        );
    }

    /// Shall the packet be used? In the permissive mode, a failure is just logged
    /// (`babel_auth_check`).
    fn check_auth(&mut self, core: &mut Core, id: IfaceId, info: &RxInfo, pkt: &[u8], b: &Body<'_>) -> bool {
        let i = &self.ifaces[id];
        if !i.cf.has_auth() {
            return true;
        }
        let (from, name) = (info.faddr, i.iface.name.clone());
        let is_permissive = i.cf.auth_type == AuthType::MacPermissive;
        trace!(core, self.id, D_PACKETS, "Checking packet authentication signature");
        if self.is_authentic(core, id, info, pkt, b) {
            trace!(core, self.id, D_PACKETS, "Packet from {from} via {name} authenticated successfully");
            return true;
        }
        if let Some(n) = self.find_neighbor(id, from) {
            self.neighbors[n].auth.has_passed = false;
        }
        let result = if is_permissive { " but accepted in permissive mode" } else { "" };
        trace!(core, self.id, D_PACKETS, "Packet from {from} via {name} failed authentication{result}");
        is_permissive
    }
    fn is_authentic(
        &mut self,
        core: &mut Core,
        id: IfaceId,
        info: &RxInfo,
        pkt: &[u8],
        b: &Body<'_>,
    ) -> bool {
        let i = &self.ifaces[id];
        let (from, name) = (info.faddr, i.iface.name.clone());
        let header = PseudoHeader::new(from, info.fport, info.laddr, i.cf.port);
        let signed = &pkt[..HEADER_LENGTH + b.body.len()];
        let problem = match auth::check_mac(&i.cf, signed, b.trailer, &header, core.now_real()) {
            Ok(()) => None,
            Err(MacError::NoSignature) => Some("no MAC signature"),
            Err(MacError::NoMatch) => Some("no matching key"),
            Err(MacError::Damaged(f)) => {
                self.log_fault(core, id, from, f);
                return false;
            }
        };
        if let Some(why) = problem {
            self.log_packet(
                core,
                Level::Auth,
                format_args!("Authentication failed for {from} on {name} - {why}"),
            );
            return false;
        }

        let is_unicast = !info.laddr.is_multicast();
        let auth = AuthInfo::parse(b.body, is_unicast, |f| self.log_fault(core, id, from, f));
        let Some(auth) = auth else { return false };
        // The neighbor is created now to limit rates of answers.
        let Some(n) = self.get_neighbor(core, id, from) else { return false };
        let now = core.now();
        if let Some(nonce) = auth.challenge.filter(|_| self.neighbors[n].auth.allows_reply(now)) {
            self.send_challenge_reply(core, id, from, nonce.to_vec());
        }
        let result = self.neighbors[n].auth.check_counter(&auth, is_unicast, now);
        match result {
            Ok(contact) => {
                if contact != Contact::Known {
                    self.authenticated(core, id, n, contact);
                }
                return true;
            }
            Err(CounterError::Missing) => self.log_packet(
                core,
                Level::Auth,
                format_args!("Authentication failed for {from} on {name} - missing or invalid PC"),
            ),
            Err(CounterError::WrongIndex) => {
                trace!(core, self.id, D_PACKETS, "Index mismatch for packet from {from} via {name}");
                if let Some(nonce) = self.neighbors[n].auth.new_challenge(now) {
                    self.send_challenge_request(core, id, from, nonce);
                }
            }
            Err(CounterError::Low(received, last)) => {
                let kind = if is_unicast { "unicast" } else { "multicast" };
                self.log_packet(
                    core,
                    Level::Auth,
                    format_args!(
                        "Authentication failed for {from} on {name} - lower {kind} packet counter \
                         (rcv {received}, old {last})"
                    ),
                );
            }
        }
        false
    }

    /// A neighbor has answered a challenge. Its previous packets were refused, unless the mode is
    /// permissive, as ours may have been, so nobody has to wait for the next regular hello and
    /// update.
    fn authenticated(&mut self, core: &mut Core, id: IfaceId, n: NeighborId, contact: Contact) {
        if self.ifaces[id].cf.auth_type == AuthType::MacPermissive {
            return;
        }
        if contact == Contact::Restarted {
            self.neighbors[n].reset(core.now());
            self.check_at(core, self.neighbors[n].next_expiry());
            self.update_cost(core, n);
            self.retract_all(core, n);
        }
        self.request_table(core, id, self.neighbors[n].addr);
        self.greet_all(core, id);
    }
    /// A neighbor does not know its old routes after a new start, and may use us instead.
    fn resynchronize(&mut self, core: &mut Core, id: IfaceId, n: NeighborId) {
        if self.neighbors[n].routes.len() > 0 {
            self.retract_all(core, n);
            self.request_table(core, id, self.neighbors[n].addr);
        }
    }

    fn handle_message(&mut self, core: &mut Core, id: IfaceId, from: IpAddr, m: Message) {
        match m {
            Message::AckRequest { nonce, interval } => {
                trace!(core, self.id, D_PACKETS, "Handling ACK request nonce {nonce} interval {interval}");
                self.send_ack(core, id, from, nonce);
                self.hurry(core, id, interval);
            }
            Message::Ack { nonce } => {
                trace!(core, self.id, D_PACKETS, "Handling ACK nonce {nonce}");
                if let Some(n) = self.find_neighbor(id, from) {
                    self.acknowledge(core, id, nonce, n);
                }
            }
            Message::Hello { is_unicast, seqno, interval, timestamp } => {
                let kind = if is_unicast { "unicast hello" } else { "hello" };
                trace!(core, self.id, D_PACKETS, "Handling {kind} seqno {} interval {interval}", seqno.0);
                self.handle_hello(core, id, from, (is_unicast, seqno, interval), timestamp);
            }
            Message::Ihu { to, rxcost, interval, timestamps } => {
                // Ignore those which are not about us.
                if to.is_none_or(|a| a == self.ifaces[id].local) {
                    trace!(core, self.id, D_PACKETS, "Handling IHU rxcost {rxcost} interval {interval}");
                    self.handle_ihu(core, id, from, rxcost, interval, timestamps);
                }
            }
            Message::Update(u) => self.handle_update(core, id, from, &u),
            Message::RouteRequest(None) => {
                trace!(core, self.id, D_PACKETS, "Handling wildcard route request");
                self.answer_by_table(core, id);
                // It could not use the routes if it did not know the cost of the link.
                let now = core.now();
                let wants_ihu = |n: &BabelNeighbor| n.is_heard() && now - n.last_ihu >= GREETING_GAP;
                if let Some(n) = self.find_neighbor(id, from).filter(|n| wants_ihu(&self.neighbors[*n])) {
                    self.greet(core, id, n);
                }
            }
            Message::RouteRequest(Some(net)) => self.handle_route_request(core, id, from, &net),
            Message::SeqnoRequest { net, router_id, seqno, hop_count } => {
                trace!(
                    core,
                    self.id,
                    D_PACKETS,
                    "Handling seqno request for {net} router-id {} seqno {} hop count {hop_count}",
                    RouterId64(router_id),
                    seqno.0
                );
                self.handle_seqno_request(core, id, from, &net, (router_id, seqno), hop_count);
            }
            // They were used for authentication already.
            Message::ChallengeRequest(_) | Message::ChallengeReply(_) => {}
        }
    }

    /// `babel_handle_hello`
    fn handle_hello(
        &mut self,
        core: &mut Core,
        id: IfaceId,
        from: IpAddr,
        (is_unicast, seqno, interval): (bool, Seqno, Btime),
        timestamp: Option<u32>,
    ) {
        let Some(nid) = self.get_neighbor(core, id, from) else { return };
        let n = &mut self.neighbors[nid];
        if let Some(t) = timestamp {
            n.last_timestamp = Some((t, core.now()));
        }
        let contact = n.receive_hello(is_unicast, seqno, interval, core.now());
        let expiry = n.next_expiry();
        self.check_at(core, expiry);
        if contact == Contact::Restarted {
            self.resynchronize(core, id, nid);
        }
        self.update_cost(core, nid);

        if contact != Contact::Known {
            self.greet(core, id, nid);
        }
    }
    /// Tell a neighbor which has just started that it was heard, so that it can use the link
    /// without waiting for the next regular message.
    fn greet(&mut self, core: &mut Core, id: IfaceId, nid: NeighborId) {
        if self.ifaces[id].cf.send_timestamps {
            // Timestamps in IHU need a hello in the same packet.
            self.neighbors[nid].ihu_countdown = 0;
            self.greet_all(core, id);
        } else {
            self.send_ihu(core, id, nid);
        }
    }

    /// `babel_handle_ihu`
    fn handle_ihu(
        &mut self,
        core: &mut Core,
        id: IfaceId,
        from: IpAddr,
        rxcost: u16,
        interval: Btime,
        timestamps: Option<(u32, u32)>,
    ) {
        let Some(nid) = self.get_neighbor(core, id, from) else { return };
        let i = &self.ifaces[id];
        let (n, now) = (&mut self.neighbors[nid], core.now());
        let expiry = now + interval * 7 / 2;
        // Link cost must be positive (RFC 8966 section 3.4.3). Treat zero as
        // unreachable before computing ETX or adding the RTT cost.
        let txcost = if rxcost == 0 { INFINITY } else { rxcost };
        (n.txcost, n.ihu_expiry) = (txcost, Some(expiry));
        if let Some(rtt) =
            timestamps.and_then(|(sent, rcvd)| n.receive_timestamps(sent, rcvd, now, i.cf.rtt_decay))
        {
            trace!(
                core,
                self.id,
                D_EVENTS,
                "RTT sample for neighbour {from} on {}: {} us (srtt {} ms)",
                i.iface.name,
                rtt.to_us(),
                n.srtt * 1000
            );
        }
        n.forget_old_rtt(now);
        self.check_at(core, expiry);
        self.update_cost(core, nid);
    }

    /// `babel_handle_update`
    fn handle_update(&mut self, core: &mut Core, id: IfaceId, from: IpAddr, u: &Update) {
        match &u.net {
            None => trace!(core, self.id, D_PACKETS, "Handling wildcard retraction"),
            Some(net) => trace!(
                core,
                self.id,
                D_PACKETS,
                "Handling update for {net} with seqno {} metric {}",
                u.seqno.0,
                u.metric
            ),
        }
        let Some(nid) = self.find_neighbor(id, from) else { return };
        let Some(net) = &u.net else { return self.retract_all(core, nid) };
        if u.metric < INFINITY && self.is_acceptable(core, id, net, u) {
            self.receive_route(core, nid, net, u);
        } else if let Some(e) = self.tables.find(net) {
            // The neighbor does not have its previous route any more, even when we cannot use
            // the new one. Neither the router ID nor the next hop of a retraction matter.
            self.retract_route(core, e, nid);
        }
    }
    /// Can a route be used at all?
    fn is_acceptable(&self, core: &Core, id: IfaceId, net: &NetAddr, u: &Update) -> bool {
        // The neighbor uses our own route.
        if u.router_id == self.router_id {
            return false;
        }
        let is_extended = net.net_type() == NetType::Ip4 && u.next_hop.is_ip6();
        if is_extended && !self.ifaces[id].cf.extended_next_hop {
            return false;
        }
        self.channel(net).is_some_and(|ch| core.channels[ch].state == ChState::Up)
    }
    /// All routes of the neighbor are lost (RFC 8966, section 4.6.9).
    fn retract_all(&mut self, core: &mut Core, id: NeighborId) {
        let routes = self.neighbors.get(id).map(|n| n.live.to_vec()).unwrap_or_default();
        for e in routes {
            self.retract_route(core, e, id);
        }
    }
    fn receive_route(&mut self, core: &mut Core, nid: NeighborId, net: &NetAddr, u: &Update) {
        let now = core.now();
        let n = &mut self.neighbors[nid];
        let (metric, smoothing) = (n.metric(u.metric), n.smoothing);
        let id = self.tables.get_or_insert(net, now);
        let Some(en) = self.tables.get_mut(id) else { return };
        let source = en.source(u.router_id);
        let is_feasible = en.is_feasible(u.router_id, u.seqno, u.metric);
        let is_selected = en.selected == Some(nid);

        // Such a route could become the best one if it had a newer number
        // (RFC 8966, section 3.8.2.2).
        let best = en.selected_route().map(|r| r.metric);
        let is_wanted = metric != INFINITY && (is_selected || best.is_none_or(|b| metric < b));
        let request = source.filter(|_| !is_feasible && is_wanted).cloned();
        // An unfeasible update of the selected route is ignored if the source is the
        // same.
        let is_ignored =
            is_selected && !is_feasible && en.selected_route().is_some_and(|r| r.router_id == u.router_id);
        if let Some(s) = request {
            self.request_feasible(core, id, net, &s, nid);
        }
        if is_ignored {
            return;
        }

        if let Some(n) = self.neighbors.get_mut(nid) {
            n.live.insert(id);
        }
        let Some(en) = self.tables.get_mut(id) else { return };
        let r = match en.routes.iter().position(|r| r.from == nid) {
            Some(i) => &mut en.routes[i],
            None => {
                if let Some(n) = self.neighbors.get_mut(nid) {
                    n.routes.insert(id);
                }
                en.routes.push(Route::new(nid));
                let last = en.routes.len() - 1;
                &mut en.routes[last]
            }
        };
        r.expires = now + u.interval * 7 / 2;
        r.refresh = now + u.interval * 5 / 2;
        let next_check = r.refresh;
        let new = (is_feasible, u.seqno, metric, u.metric, u.router_id, u.next_hop);
        let old = (r.is_feasible, r.seqno, r.metric, r.advertised_metric, r.router_id, r.next_hop);
        if new != old {
            r.set_metric(metric, smoothing, now);
            (r.is_feasible, r.seqno, r.advertised_metric) = (is_feasible, u.seqno, u.metric);
            (r.router_id, r.next_hop) = (u.router_id, u.next_hop);
            // Those who asked for it have to know.
            if let Some(request) = en.satisfy_request(u.router_id, u.seqno) {
                en.updated = now;
                self.trigger_update(core, true);
                self.pass_answer(core, id, nid, request.asked_by);
            }
            self.select_route(core, id, Some(nid));
        }
        self.check_at(core, next_check);
    }

    /// Answer by an update, or by a retraction when there is no route (RFC 8966,
    /// section 3.8.1.1).
    fn handle_route_request(&mut self, core: &mut Core, id: IfaceId, from: IpAddr, net: &NetAddr) {
        trace!(core, self.id, D_PACKETS, "Handling route request for {net}");
        let is_known = |e: &EntryId| self.tables.get(*e).is_some_and(|en| en.valid != Validity::Dummy);
        if let Some(e) = self.tables.find(net).filter(is_known) {
            self.answer_request(core, id, from, e);
        } else if self.may_answer_to_all(id) {
            self.send_retraction(core, id, net);
        }
    }
    /// Send an update about an entry, by a request. When such ones are not sent on the link
    /// otherwise, it is only for the neighbor which has asked.
    fn answer_request(&mut self, core: &mut Core, id: IfaceId, from: IpAddr, e: EntryId) {
        if self.is_advertised(id, e) {
            if let Some(en) = self.tables.get_mut(e) {
                en.updated = core.now();
            }
            self.trigger_iface(core, id, false);
        } else {
            self.send_entry(core, id, from, e);
        }
    }
    /// A route which somebody was asking for has come from the neighbor `from`. The one who
    /// asked may be on the same link, and the split horizon is not valid for the answer: the
    /// update may have been only for us.
    fn pass_answer(&mut self, core: &mut Core, e: EntryId, from: NeighborId, asked_by: Option<NeighborId>) {
        let Some(asking) = asked_by.and_then(|n| self.neighbors.get(n)) else { return };
        let (id, addr) = (asking.iface, asking.addr);
        if self.neighbors[from].iface == id && self.ifaces[id].has_split_horizon() {
            self.send_entry(core, id, addr, e);
        }
    }

    /// Somebody needs a route with at least the given number from the router with
    /// the given ID (RFC 8966, section 3.8.1.2).
    fn handle_seqno_request(
        &mut self,
        core: &mut Core,
        id: IfaceId,
        from: IpAddr,
        net: &NetAddr,
        (router_id, seqno): (u64, Seqno),
        hop_count: u8,
    ) {
        let Some(e) = self.tables.find(net) else { return };
        let Some(en) = self.tables.get(e) else { return };
        if en.valid == Validity::Dummy || en.metric == INFINITY {
            return;
        }
        if en.router_id != router_id || en.seqno.is_at_least(seqno) {
            // The current route is good enough.
            self.answer_request(core, id, from, e);
        } else if router_id == self.router_id {
            self.increase_seqno = true;
            if let Some(en) = self.tables.get_mut(e) {
                en.updated = core.now();
            }
            self.trigger_update(core, false);
        } else if hop_count > 1 {
            let Some(asking) = self.find_neighbor(id, from) else { return };
            let Some(target) = self.tables.get(e).and_then(|en| en.request_target(asking, router_id)) else {
                trace!(
                    core,
                    self.id,
                    D_PACKETS,
                    "No neighbor to forward seqno request for {net} router-id {} seqno {} to",
                    RouterId64(router_id),
                    seqno.0
                );
                return;
            };
            self.add_request(core, e, (router_id, seqno), Some((hop_count - 1, target, asking)));
        }
    }
}

impl Entry {
    /// Remove a request answered by a route (`babel_satisfy_seqno_request`).
    fn satisfy_request(&mut self, router_id: u64, seqno: Seqno) -> Option<Request> {
        let is_answered = |r: &Request| r.router_id == router_id && seqno.is_at_least(r.seqno);
        let i = self.requests.iter().position(is_answered)?;
        Some(self.requests.remove(i))
    }
    /// Neighbor which shall forward a request: with the best feasible route, or
    /// with the best one at all (`babel_find_seqno_request_target`). Those with a route from the
    /// wanted router go first. Others would answer by their own route, and we would not use it when it is not
    /// better than ours, so the one who asks would never get anything usable.
    fn request_target(&self, asking: NeighborId, router_id: u64) -> Option<NeighborId> {
        let routes = || self.routes.iter().filter(|r| r.from != asking && r.metric < INFINITY);
        let key = |r: &&Route| (r.router_id != router_id, r.metric);
        let best = routes().filter(|r| self.is_still_feasible(r)).min_by_key(key);
        best.or_else(|| routes().min_by_key(key)).map(|r| r.from)
    }
}
