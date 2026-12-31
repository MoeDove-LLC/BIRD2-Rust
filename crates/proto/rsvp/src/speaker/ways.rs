//! Changes of routes and links, and neighbors which fail.

use super::path::check_demand;
use super::*;
use crate::packet;

/// Which one of several equal ways is taken.
#[derive(Clone, Copy)]
pub(super) enum Choice {
    Any,
    /// This one as long as it is among them.
    Present(NextHop),
    /// The one behind this, which was tried last and has failed.
    After(NextHop),
}
impl Choice {
    pub fn of(self, hops: &[NextHop]) -> Option<NextHop> {
        let place = |hop: NextHop| hops.iter().position(|h| *h == hop);
        let i = match self {
            Choice::Any => None,
            Choice::Present(hop) => place(hop),
            Choice::After(hop) => place(hop).map(|i| (i + 1) % hops.len()),
        };
        hops.get(i.unwrap_or(0)).copied()
    }
}

impl Speaker {
    // Routes

    /// The way to addresses in this network may be another one, or there is none any more. LSPs which are
    /// not bound to their way by a strict step follow it after a while (RFC 2205 3.6). Those which have
    /// no way now stay where they are as long as they work there.
    pub fn routes_changed(&mut self, now: Btime, net: Prefix) {
        let mut lsps: Vec<u32> = vec![];
        let first = (Prefix { address: net.address, len: 0 }, 0);
        let last = Ip4(net.address.0 | !Ip4::mkmask(net.len).0);
        lsps.extend(self.asked.range(first..).take_while(|(p, _)| p.address <= last).map(|(_, l)| *l));
        // Steps for larger networks which include this one. Those with the same address were found above.
        for len in 0..net.len {
            let p = Prefix::new(net.address, len);
            if p.address != net.address {
                lsps.extend(self.asked.range((p, 0)..=(p, u32::MAX)).map(|(_, l)| *l));
            }
        }
        let at = now + self.options.reroute_delay;
        lsps.into_iter().for_each(|l| self.repair_at(at, l));
        self.wake_tunnels(at);
        // Routers further away see such a change as well. One of them may be the reason why a tunnel is down.
        let tunnels = self.by_endpoint.range((net.address, 0)..=(last, u16::MAX));
        for id in tunnels.map(|(_, id)| *id).collect::<Vec<_>>() {
            self.hasten(at, id);
        }
    }
    /// Look for the way of an LSP again. Calls have growing times, as the delay is always the same.
    pub(super) fn repair_at(&mut self, at: Btime, l: u32) {
        let Some(lsp) = self.lsps.get_mut(l) else { return };
        if !std::mem::replace(&mut lsp.is_in_repair, true) {
            let place = self.repairs.partition_point(|(t, _)| *t <= at);
            self.repairs.insert(place, (at, l));
        }
    }
    /// Follow the route of all inputs again. Nothing happens when the next router stays the same.
    pub(super) fn look_again(&mut self, now: Btime, outside: &mut dyn Outside, l: u32) {
        let mut i = 0;
        while self.lsps.get(l).is_some_and(|lsp| i < lsp.inputs.len()) {
            if self.follow_again(now, outside, l, i) {
                i += 1;
            }
        }
        self.update(now, outside, l, &Objects::default());
    }
    /// The same for one of them. `false` when it had to be removed.
    fn follow_again(&mut self, now: Btime, outside: &mut dyn Outside, l: u32, i: usize) -> bool {
        let Some(lsp) = self.lsps.get(l) else { return false };
        let input = &lsp.inputs[i];
        let previous = input.from.and_then(|f| {
            let iface = self.neighbors.get(f.neighbor)?.address.iface;
            Some(NextHop { iface, address: f.hop.address })
        });
        let c = &input.content;
        let choice = match input.next {
            Next::Hop(hop) => Choice::Present(hop),
            Next::Egress => Choice::Any,
        };
        let d = self.follow(outside, lsp.session.endpoint, c.route.as_deref(), previous, choice);
        let d = d.and_then(|d| match d.next {
            _ if lsp.clashes(&d, Some(i)) => Err(Error::LOOP.into()),
            Next::Hop(hop) if d.next != input.next => {
                let demand = check_demand(hop.iface, lsp.session, lsp.sender, &c.traffic, &c.attribute());
                outside.admit(&demand).map(|()| d).map_err(BadRoute::from)
            }
            _ => Ok(d),
        });
        let is_ready = lsp.is_ready(input.next);
        match d {
            Err(bad) => {
                // The present way still works, whatever the IGP thinks. When it fails, its end comes from
                // there. The ingress may know a better one.
                let (error, rest) = (bad.error, bad.rest.map(explicit_route).unwrap_or_default());
                if !is_ready && !self.go_back(now, outside, l) {
                    self.fail_input(now, l, i, error, &Objects::new(&rest));
                    return false;
                }
            }
            Ok(d) if d.next == input.next && d.route.as_deref() == input.next_route.as_deref() => {}
            // Our own LSPs get another one beside them.
            Ok(_) if input.from.is_none() => {
                self.news.push_back((lsp.session.tunnel, lsp.sender.lsp, News::OtherWay));
            }
            Ok(d) => self.change_way(l, i, d),
        }
        true
    }
    fn change_way(&mut self, l: u32, i: usize, d: Decision) {
        let Some(lsp) = self.lsps.get_mut(l) else { return };
        let was_ready = lsp.is_ready(lsp.inputs[i].next);
        let input = &mut lsp.inputs[i];
        let old = Before { next: input.next, next_route: input.next_route.take(), may_return: true };
        if was_ready && old.next != d.next {
            input.before = Some(Box::new(old));
        }
        input.next = d.next;
        input.next_route = d.route.map(Into::into);
        let before = std::mem::replace(&mut input.asked, d.asked);
        self.forget_way(l, before);
        if let Some(p) = d.asked {
            self.asked.insert((p, l));
        }
        self.mark_output(l, d.next);
    }
    /// The new way of an LSP has failed. When the one before still has its reservation, the LSP returns
    /// to it, until routes change again.
    pub(super) fn go_back(&mut self, now: Btime, outside: &mut dyn Outside, l: u32) -> bool {
        let Some(lsp) = self.lsps.get_mut(l) else { return false };
        let Lsp { inputs, outputs, .. } = lsp;
        let mut has_returned = false;
        for input in inputs.iter_mut() {
            let works = |o: &Output| o.is_leaving && o.reservation.is_some();
            let is_there =
                |b: &mut Box<Before>| b.may_return && outputs.iter().any(|o| works(o) && o.next() == b.next);
            if let Some(b) = input.before.take_if(is_there) {
                (input.next, input.next_route) = (b.next, b.next_route);
                has_returned = true;
            }
        }
        if has_returned {
            self.update(now, outside, l, &Objects::default());
        }
        has_returned
    }

    // Loss of neighbors

    pub(super) fn interface_lost(&mut self, now: Btime, outside: &mut dyn Outside, iface: u32) {
        let is_there = |n: &u32| self.neighbors.get(*n).is_some_and(|n| n.address.iface == iface);
        for n in self.neighbors.numbers().into_iter().filter(is_there).collect::<Vec<_>>() {
            self.neighbor_lost(now, outside, n);
            self.forget_neighbor(n);
        }
        self.drop_messages(iface);
    }
    /// What BFD says about a neighbor which was told by [`Action::Neighbor`]. One which has failed
    /// gets no new LSPs until it is usable again, whatever its Hellos say.
    pub fn set_neighbor_usable(
        &mut self,
        now: Btime,
        outside: &mut dyn Outside,
        address: NextHop,
        is_usable: bool,
    ) {
        let Some(n) = self.neighbors.find(&address) else { return };
        let Some(neighbor) = self.neighbors.get_mut(n).filter(|x| x.is_told) else { return };
        let was_down = neighbor.is_down();
        neighbor.is_unusable = !is_usable;
        match (was_down, neighbor.is_down()) {
            (false, true) => {
                self.report(Report::NeighborLost { address });
                self.neighbor_lost(now, outside, n);
                // It is remembered for a while.
                self.neighbor_idle(now, n);
            }
            (true, false) => self.neighbor_back(now, n),
            _ => {}
        }
        self.settle(now, outside);
    }
    pub(super) fn neighbor_back(&mut self, now: Btime, n: u32) {
        if self.neighbors.get(n).is_some_and(|x| !x.has_states()) {
            self.neighbor_idle(now, n);
        }
        self.wake_tunnels(now);
    }
    /// All common states are gone. A link which fails means the same (RFC 3209 5).
    fn neighbor_lost(&mut self, now: Btime, outside: &mut dyn Outside, n: u32) {
        let sides = self.neighbors.get(n).map(|x| x.sides()).unwrap_or_default();
        for Side { lsp: l, is_output } in sides {
            let Some(lsp) = self.lsps.get(l) else { continue };
            if !is_output {
                if let Some(i) = lsp.input_from(n) {
                    self.remove_input(now, l, i);
                }
            } else if let Some(o) = lsp.output_to(n) {
                self.output_lost(now, outside, l, o);
            }
            self.update(now, outside, l, &Objects::default());
        }
    }
    /// The LSP has no way any more. The ingress can find another one sooner than we can, as our routes do not
    /// know about the failure yet.
    fn output_lost(&mut self, now: Btime, outside: &mut dyn Outside, l: u32, o: usize) {
        let Some(lsp) = self.lsps.get(l) else { return };
        let next = lsp.outputs[o].next();
        self.remove_output(now, outside, l, o, None);
        while let Some(lsp) = self.lsps.get(l) {
            let Some(i) = lsp.inputs.iter().position(|i| i.next == next) else { return };
            if lsp.inputs[i].from.is_none() {
                self.news.push_back((lsp.session.tunnel, lsp.sender.lsp, News::End(Cause::NeighborLost)));
                self.remove_input(now, l, i);
            } else {
                self.fail_input(now, l, i, Error::NO_ROUTE, &Objects::default());
            }
        }
    }

    // Neighbors without common states

    /// The last common state is gone, or a Hello was heard without one.
    pub(super) fn neighbor_idle(&mut self, now: Btime, n: u32) {
        let is_crowded = self.neighbors.is_crowded();
        let Some(neighbor) = self.neighbors.get_mut(n) else { return };
        neighbor.rest(now);
        if !neighbor.is_down() {
            // Nobody needs to know now whether it is alive.
            neighbor.hello.track(now, false);
            if std::mem::take(&mut neighbor.is_told) {
                let address = neighbor.address;
                self.actions.push_back(Action::Neighbor { address, is_present: false });
            }
        }
        if is_crowded {
            self.forget_neighbor(n);
        }
    }
    fn forget_neighbor(&mut self, n: u32) {
        if let Some(neighbor) = self.neighbors.remove(n).filter(|x| x.is_told) {
            self.actions.push_back(Action::Neighbor { address: neighbor.address, is_present: false });
        }
    }

    // Hellos

    /// The options of an interface have changed.
    pub(super) fn track_neighbors(&mut self, now: Btime, iface: u32) {
        let is_on = self.ifaces.get(&iface).is_some_and(|i| i.hello.is_some());
        for n in self.neighbors.numbers() {
            let neighbor = self.neighbors.get_mut(n).filter(|x| x.address.iface == iface);
            let Some(x) = neighbor.filter(|x| x.has_states() || x.is_down()) else { continue };
            x.hello.track(now, is_on);
            // Without questions, nobody would hear that it is back.
            if !is_on && std::mem::take(&mut x.is_silent) {
                self.neighbor_back(now, n);
            }
        }
    }
    pub(super) fn receive_hello(
        &mut self,
        now: Btime,
        outside: &mut dyn Outside,
        at: &Arrival,
        h: &packet::Hello,
    ) {
        let Some(interval) = self.ifaces.get(&at.iface).map(|i| i.hello) else { return };
        match self.neighbors.find(&at.sender()) {
            Some(n) => {
                let number = self.new_instance();
                let Some(neighbor) = self.neighbors.get_mut(n) else { return };
                let is_lost = neighbor.hello.hear(now, h, interval, number);
                let was_silent = std::mem::take(&mut neighbor.is_silent);
                let answer = neighbor.hello.answer(h);
                if is_lost && neighbor.has_states() {
                    self.report(Report::NeighborLost { address: at.sender() });
                    self.neighbor_lost(now, outside, n);
                }
                if let Some(neighbor) = self.neighbors.get_mut(n).filter(|x| !x.has_states()) {
                    neighbor.rest(now);
                }
                if h.is_request {
                    self.send_hello(at, answer);
                }
                if was_silent {
                    self.neighbor_back(now, n);
                }
            }
            // Others get an answer, too, but no memory.
            None if h.is_request => self.send_hello(at, Hello::new(self.instance(at.iface)).answer(h)),
            None => {}
        }
    }
    /// The answer comes from the address which was asked (RFC 3209 5.4).
    fn send_hello(&mut self, at: &Arrival, h: packet::Hello) {
        let source = if self.is_ours(at.to) { Some(at.to) } else { None };
        let datagram = self.direct(at.sender(), source, h.ttl, &h.encode());
        self.send(datagram);
    }
    /// Ask a neighbor when it is time for that, and see whether it was silent for too long.
    pub(super) fn hello_due(&mut self, now: Btime, outside: &mut dyn Outside, n: u32) {
        let number = self.new_instance();
        let Some(neighbor) = self.neighbors.get_mut(n) else { return };
        let address = neighbor.address;
        if !neighbor.has_states() && neighbor.idle_until <= now {
            return self.forget_neighbor(n);
        }
        let interval = self.ifaces.get(&address.iface).and_then(|i| i.hello);
        if interval.is_some_and(|t| neighbor.hello.is_late(now, t)) {
            neighbor.hello.renew(number);
            neighbor.is_silent = true;
            self.report(Report::NeighborLost { address });
            self.neighbor_lost(now, outside, n);
            self.neighbor_idle(now, n);
        }
        self.ask(now, n);
    }
    pub(super) fn ask(&mut self, now: Btime, n: u32) {
        let Some(neighbor) = self.neighbors.get_mut(n) else { return };
        let address = neighbor.address;
        let interval = self.ifaces.get(&address.iface).and_then(|i| i.hello);
        if let Some(h) = interval.and_then(|t| neighbor.hello.request(now, t)) {
            let datagram = self.direct(address, None, h.ttl, &h.encode());
            self.send(datagram);
        }
    }
}
