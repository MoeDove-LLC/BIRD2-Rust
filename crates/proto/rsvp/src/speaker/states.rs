//! Changes of the states of one LSP. Events change inputs and reservations; [`Speaker::update`] does
//! everything which follows from that: outputs, labels, entries, and messages to both sides.

use super::*;

/// What an input gets for its packets.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Wanted {
    /// This label has a meaning of its own.
    Null(u32),
    /// A label of ours with this entry.
    Entry(Entry),
}

impl Speaker {
    pub(super) fn find(&self, session: &Session, sender: &Sender) -> Option<u32> {
        let all = self.sessions.get(session)?;
        all.binary_search_by_key(sender, |(s, _)| *s).ok().map(|i| all[i].1)
    }
    pub(super) fn need_lsp(&mut self, session: Session, sender: Sender) -> u32 {
        let all = self.sessions.entry(session).or_default();
        match all.binary_search_by_key(&sender, |(s, _)| *s) {
            Ok(i) => all[i].1,
            Err(i) => {
                let l = self.lsps.add(Lsp::new(session, sender));
                all.insert(i, (sender, l));
                l
            }
        }
    }
    /// All LSPs of a session.
    pub(super) fn members(&self, session: &Session) -> impl Iterator<Item = (u32, &Lsp)> {
        let all = self.sessions.get(session).into_iter().flatten();
        all.filter_map(|(_, l)| Some((*l, self.lsps.get(*l)?)))
    }
    /// A reservation of the session for one of these senders. All of a session have the same style, and
    /// shared ones the same service.
    pub(super) fn some_reservation(
        &self,
        session: &Session,
        is_meant: impl Fn(&Sender) -> bool,
    ) -> Option<&Reservation> {
        let members = self.members(session).filter(|(_, l)| is_meant(&l.sender));
        members.into_iter().find_map(|(_, l)| l.outputs.iter().find_map(|o| o.reservation.as_deref()))
    }

    // Common states with neighbors

    pub(super) fn need_neighbor(&mut self, a: NextHop) -> u32 {
        self.neighbors.need(a, self.instance(a.iface))
    }
    fn timing(&mut self, side: Side, n: u32) -> Option<&mut Timing> {
        self.lsps.get_mut(side.lsp)?.timing(side.is_output, n)
    }
    pub(super) fn enter(&mut self, now: Btime, side: Side, n: u32) {
        let Speaker { lsps, neighbors, ifaces, actions, .. } = self;
        let timing = lsps.get_mut(side.lsp).and_then(|l| l.timing(side.is_output, n));
        let (Some(neighbor), Some(timing)) = (neighbors.get_mut(n), timing) else { return };
        let (mut is_new, mut is_back) = (false, false);
        if !neighbor.has_states() {
            // We send nothing to one which was silent, so it has begun, and lives.
            is_back = std::mem::take(&mut neighbor.is_silent);
            neighbor.is_heard = false;
            neighbor.hello.begin();
            if ifaces.get(&neighbor.address.iface).is_some_and(|i| i.hello.is_some()) {
                neighbor.hello.track(now, true);
            }
            is_new = true;
        }
        neighbor.enter(side, timing);
        if !std::mem::replace(&mut neighbor.is_told, true) {
            actions.push_back(Action::Neighbor { address: neighbor.address, is_present: true });
        }
        if is_new {
            // Before any message about the state. When this router has begun a new life, the neighbor sees that by our
            // number, and forgets everything which it has heard until then.
            self.ask(now, n);
        }
        if is_back {
            self.neighbor_back(now, n);
        }
    }
    fn leave(&mut self, now: Btime, side: Side, n: u32, timing: &Timing) {
        let Some(neighbor) = self.neighbors.get_mut(n) else { return };
        neighbor.leave(side, timing);
        if !neighbor.has_states() {
            self.neighbor_idle(now, n);
        }
    }
    /// Put a state into the queue of its neighbor again, which was taken out there.
    fn queue(&mut self, side: Side, n: u32) {
        let Speaker { lsps, neighbors, .. } = self;
        let timing = lsps.get_mut(side.lsp).and_then(|l| l.timing(side.is_output, n));
        if let (Some(neighbor), Some(timing)) = (neighbors.get_mut(n), timing) {
            neighbor.enter(side, timing);
        }
    }
    /// What has come from the neighbor is valid until this time, which can be earlier than before.
    pub(super) fn prolong(&mut self, side: Side, n: u32, expires: Btime) {
        if let Some(timing) = self.timing(side, n) {
            timing.expires = expires;
        }
        self.hurry(side, n);
    }
    /// The times of a state have changed.
    pub(super) fn hurry(&mut self, side: Side, n: u32) {
        let Speaker { lsps, neighbors, .. } = self;
        let timing = lsps.get_mut(side.lsp).and_then(|l| l.timing(side.is_output, n));
        if let (Some(neighbor), Some(timing)) = (neighbors.get_mut(n), timing) {
            neighbor.hurry(side, timing);
        }
    }

    /// Let the message about a state wait for the socket, where it is made. A change is repeated soon.
    pub(super) fn mark(&mut self, side: Side, n: u32, is_change: bool) {
        self.last_ticket = self.last_ticket.checked_add(1).unwrap_or(1);
        let ticket = self.last_ticket;
        let Some(timing) = self.timing(side, n) else { return };
        if is_change {
            timing.early = 0;
        }
        timing.refresh = Btime::INFINITY;
        if timing.ticket == 0 {
            timing.ticket = ticket;
            self.wait_for_socket(side, n, ticket);
        }
    }
    /// The next router has to hear about a change.
    pub(super) fn mark_output(&mut self, l: u32, next: Next) {
        let Some(lsp) = self.lsps.get(l) else { return };
        if let Some(to) = lsp.output(next).and_then(|o| lsp.outputs[o].to) {
            self.mark(Side { lsp: l, is_output: true }, to.neighbor, true);
        }
    }
    /// The reservation of all inputs with this way has changed.
    pub(super) fn mark_inputs(&mut self, l: u32, next: Next) {
        let Some(lsp) = self.lsps.get(l) else { return };
        let uses = |i: &&Input| i.next == next || i.before.as_ref().is_some_and(|b| b.next == next);
        let inputs = lsp.inputs.iter().filter(uses).filter(|i| i.label.is_some());
        let neighbors: SmallVec<[u32; 1]> = inputs.filter_map(|i| Some(i.from?.neighbor)).collect();
        neighbors.into_iter().for_each(|n| self.mark(Side { lsp: l, is_output: false }, n, true));
    }

    /// The time of a state has come.
    pub(super) fn side_due(&mut self, now: Btime, outside: &mut dyn Outside, side: Side, n: u32) {
        let Some(timing) = self.timing(side, n) else { return };
        let (is_expired, is_refresh) = (timing.expires <= now, timing.refresh <= now);
        let output = self.lsps.get(side.lsp).filter(|_| side.is_output).and_then(|lsp| lsp.output_to(n));
        let is_leaving =
            output.is_some_and(|o| self.lsps.get(side.lsp).is_some_and(|l| l.outputs[o].is_leaving));
        if is_refresh && !is_leaving {
            self.mark(side, n, false);
        }
        self.queue(side, n);
        if is_expired {
            self.expire(now, outside, side, n);
        } else if is_leaving && is_refresh && !self.go_back(now, outside, side.lsp) {
            // Nothing leads back there.
            self.remove_output(now, outside, side.lsp, output.unwrap_or_default(), Some(&Objects::default()));
            self.update(now, outside, side.lsp, &Objects::default());
        }
    }
    /// The neighbor has not repeated its messages (RFC 2205 2.4: others are told by tears).
    fn expire(&mut self, now: Btime, outside: &mut dyn Outside, side: Side, n: u32) {
        let Some(lsp) = self.lsps.get(side.lsp) else { return };
        if !side.is_output {
            if let Some(i) = lsp.input_from(n) {
                self.remove_input(now, side.lsp, i);
            }
        } else if let Some(o) = lsp.output_to(n) {
            self.end_reservation(outside, side.lsp, o);
        }
        self.update(now, outside, side.lsp, &Objects::default());
    }

    // Inputs

    /// Add an input, which is the last one from now on, or put it in the place of an older one of the same
    /// neighbor.
    pub(super) fn put_input(&mut self, now: Btime, l: u32, mut input: Input) {
        let from = input.from.map(|f| f.neighbor);
        let Some(lsp) = self.lsps.get_mut(l) else { return };
        let old = lsp.inputs.iter().position(|i| i.from.map(|f| f.neighbor) == from);
        if let Some(i) = old {
            let mut before = lsp.inputs.remove(i);
            before.timing.expires = input.timing.expires;
            input.timing = before.timing;
            (input.label, input.style, input.quiet_until) = (before.label, before.style, before.quiet_until);
            input.before = if input.next == before.next {
                before.before
            } else {
                let (next, next_route) = (before.next, before.next_route);
                Some(Box::new(Before { next, next_route, may_return: false }))
            };
            self.forget_way(l, before.asked);
        }
        let Some(lsp) = self.lsps.get_mut(l) else { return };
        if let Some(p) = input.asked {
            self.asked.insert((p, l));
        }
        lsp.inputs.push(input);
        if let Some(n) = from {
            let side = Side { lsp: l, is_output: false };
            if old.is_none() {
                self.foreign += 1;
                self.enter(now, side, n);
            } else {
                self.hurry(side, n);
            }
        }
    }
    /// Remove an input without a message to its router.
    pub(super) fn remove_input(&mut self, now: Btime, l: u32, i: usize) {
        let Some(lsp) = self.lsps.get_mut(l).filter(|l| i < l.inputs.len()) else { return };
        let was_chosen = lsp.chosen(lsp.inputs[i].next) == Some(i);
        let input = lsp.inputs.remove(i);
        if was_chosen {
            // The next router gets what another previous hop says.
            self.mark_output(l, input.next);
        }
        self.forget_way(l, input.asked);
        if let Some(from) = input.from {
            self.foreign -= 1;
            self.leave(now, Side { lsp: l, is_output: false }, from.neighbor, &input.timing);
        }
    }
    /// An input does not depend on the way to this network any more.
    pub(super) fn forget_way(&mut self, l: u32, asked: Option<Prefix>) {
        let Some(p) = asked else { return };
        let is_used = self.lsps.get(l).is_some_and(|lsp| lsp.inputs.iter().any(|i| i.asked == asked));
        if !is_used {
            self.asked.remove(&(p, l));
        }
    }

    // Outputs

    /// The reservation of an output is gone.
    pub(super) fn end_reservation(&mut self, outside: &mut dyn Outside, l: u32, o: usize) {
        let Some(lsp) = self.lsps.get_mut(l) else { return };
        let Some(output) = lsp.outputs.get_mut(o) else { return };
        output.timing.expires = Btime::INFINITY;
        let (Some(_), Some(to)) = (output.reservation.take(), output.to) else { return };
        // The way before a change and the new one can have the same interface, where the LSP counts once.
        let is_there = |o: &Output| o.to.is_some_and(|t| t.hop.iface == to.hop.iface);
        if !lsp.outputs.iter().any(|o| is_there(o) && o.reservation.is_some()) {
            outside.release(to.hop.iface, &lsp.session, &lsp.sender);
        }
    }
    /// Remove an output. The next router hears it, unless it cannot.
    pub(super) fn remove_output(
        &mut self,
        now: Btime,
        outside: &mut dyn Outside,
        l: u32,
        o: usize,
        tear: Option<&Objects<'_>>,
    ) {
        self.end_reservation(outside, l, o);
        let Some(lsp) = self.lsps.get_mut(l) else { return };
        let output = lsp.outputs.remove(o);
        let (session, sender) = (lsp.session, lsp.sender);
        let Some(to) = output.to else { return };
        self.leave(now, Side { lsp: l, is_output: true }, to.neighbor, &output.timing);
        let tear = tear.filter(|_| output.timing.is_known);
        if let (Some(passed), Some(hop)) = (tear, self.our_hop(to.neighbor)) {
            let message = PathTear { ttl: TTL, session, hop, passed: passed.clone(), sender }.encode();
            let datagram = self.alert(to.hop, sender.address, session.endpoint, TTL, &message);
            self.send_tear(datagram);
        }
    }
    /// How a neighbor sees us. It returns the handle, which says where a reservation belongs to. The
    /// number of the neighbor is better there than that of the interface: while an LSP moves, it can have
    /// two next routers on one interface.
    pub(super) fn our_hop(&self, n: u32) -> Option<RsvpHop> {
        let iface = self.neighbors.get(n)?.address.iface;
        self.ifaces.get(&iface).map(|i| RsvpHop { address: i.address, handle: n + 1 })
    }

    // Consequences

    /// Make everything of an LSP consistent after a change of its inputs or reservations. `tear` has
    /// unknown objects for the messages which end states.
    pub(super) fn update(&mut self, now: Btime, outside: &mut dyn Outside, l: u32, tear: &Objects<'_>) {
        self.add_outputs(now, l);
        self.drop_outputs(now, outside, l, tear);
        self.update_labels(outside, l, tear);
        let Some(lsp) = self.lsps.get_mut(l) else { return };
        for i in 0..lsp.inputs.len() {
            if lsp.is_ready(lsp.inputs[i].next) {
                lsp.inputs[i].before = None;
            }
        }
        if lsp.inputs.iter().any(|i| i.from.is_none()) {
            self.news.push_back((lsp.session.tunnel, lsp.sender.lsp, News::Change));
        }
        if lsp.inputs.is_empty() {
            self.forget_lsp(l);
        }
    }
    fn forget_lsp(&mut self, l: u32) {
        let Some(lsp) = self.lsps.remove(l) else { return };
        if let Some(all) = self.sessions.get_mut(&lsp.session) {
            all.retain(|(_, x)| *x != l);
            if all.is_empty() {
                self.sessions.remove(&lsp.session);
            }
        }
    }
    /// Remove an LSP. Routers behind us hear it, those before us do not.
    pub(super) fn end_lsp(&mut self, now: Btime, outside: &mut dyn Outside, l: u32) {
        while self.lsps.get(l).is_some_and(|lsp| !lsp.inputs.is_empty()) {
            self.remove_input(now, l, 0);
        }
        self.update(now, outside, l, &Objects::default());
    }

    /// Every way of an input has an output.
    fn add_outputs(&mut self, now: Btime, l: u32) {
        let Some(lsp) = self.lsps.get(l) else { return };
        let ways: SmallVec<[Next; 1]> = lsp.inputs.iter().map(|i| i.next).collect();
        for next in ways {
            match next {
                Next::Egress => self.reserve_here(l),
                Next::Hop(hop) => self.add_output(now, l, hop),
            }
        }
    }
    fn add_output(&mut self, now: Btime, l: u32, hop: NextHop) {
        let instance = self.instance(hop.iface);
        let Some(lsp) = self.lsps.get_mut(l) else { return };
        if lsp.output(Next::Hop(hop)).is_some() {
            return;
        }
        // It may be the way before the last change.
        match lsp.outputs.iter_mut().find(|o| o.next() == Next::Hop(hop)) {
            Some(o) => o.is_leaving = false,
            None => {
                let neighbor = self.neighbors.need(hop, instance);
                lsp.outputs.push(Output {
                    to: Some(Target { neighbor, hop }),
                    reservation: None,
                    timing: Timing::default(),
                    is_leaving: false,
                });
                self.enter(now, Side { lsp: l, is_output: true }, neighbor);
            }
        }
        self.mark_output(l, Next::Hop(hop));
    }
    /// The LSP ends here: reserve what its last Path asks for (RFC 3209 2.4).
    fn reserve_here(&mut self, l: u32) {
        let Some(lsp) = self.lsps.get(l) else { return };
        let Some(content) = lsp.chosen(Next::Egress).map(|i| &lsp.inputs[i].content) else { return };
        // A session has one style, whatever its LSPs want.
        let is_shared = content.attribute().flags & Attribute::SHARED != 0;
        let wanted = if is_shared { Style::Shared } else { Style::Fixed };
        let style = self.some_reservation(&lsp.session, |_| true).map_or(wanted, |r| r.style);
        let new = Reservation::at_egress(self.options.router, content, style).map(Box::new);
        let Some(lsp) = self.lsps.get_mut(l) else { return };
        match lsp.output(Next::Egress) {
            Some(o) if lsp.outputs[o].reservation == new => return,
            Some(o) => lsp.outputs[o].reservation = new,
            None => lsp.outputs.push(Output {
                to: None,
                reservation: new,
                timing: Timing::default(),
                is_leaving: false,
            }),
        }
        self.mark_inputs(l, Next::Egress);
    }

    /// Remove outputs which no input needs any more. The way before a change stays while the new one is
    /// not ready.
    fn drop_outputs(&mut self, now: Btime, outside: &mut dyn Outside, l: u32, tear: &Objects<'_>) {
        let deadline = now + self.options.setup_time;
        let mut o = 0;
        while let Some(lsp) = self.lsps.get_mut(l).filter(|lsp| o < lsp.outputs.len()) {
            if !lsp.needs(o) {
                self.remove_output(now, outside, l, o, Some(tear));
                continue;
            }
            let next = lsp.outputs[o].next();
            let is_wanted = lsp.inputs.iter().any(|i| i.next == next);
            let output = &mut lsp.outputs[o];
            if !is_wanted && !output.is_leaving {
                output.is_leaving = true;
                // Nothing is sent there any more.
                output.timing.refresh = deadline;
                if let Some(to) = output.to {
                    self.hurry(Side { lsp: l, is_output: true }, to.neighbor);
                }
            }
            o += 1;
        }
    }

    fn wanted(&self, lsp: &Lsp, i: usize) -> Option<Wanted> {
        let input = &lsp.inputs[i];
        let (output, r) = lsp.reservation_of(i)?;
        Some(match (hop_of(output, r), self.options.egress_label) {
            (Some(hop), _) => Wanted::Entry(Entry::Forward(hop)),
            (None, EgressLabel::Implicit) => Wanted::Null(IMPLICIT_NULL),
            (None, EgressLabel::Explicit) if input.content.l3pid == L3_IP6 => Wanted::Null(EXPLICIT_NULL6),
            (None, EgressLabel::Explicit) => Wanted::Null(EXPLICIT_NULL),
            (None, EgressLabel::Own) => Wanted::Entry(Entry::Local),
        })
    }
    /// Labels for all inputs with a reservation, with their entries. Inputs with the same way share a
    /// label, so traffic goes on without a change of an entry when another previous hop appears.
    fn update_labels(&mut self, outside: &mut dyn Outside, l: u32, tear: &Objects<'_>) {
        let Some(lsp) = self.lsps.get(l) else { return };
        let foreign = lsp.inputs.iter().enumerate().filter(|(_, i)| i.from.is_some());
        let wanted: SmallVec<[(usize, Option<Wanted>); 1]> =
            foreign.map(|(k, _)| (k, self.wanted(lsp, k))).collect();
        let mut labels: SmallVec<[(u32, Entry); 1]> = SmallVec::new();
        let mut result: SmallVec<[(usize, Option<u32>); 1]> = SmallVec::new();
        // A label which a previous hop has stays, unless another one which has it goes elsewhere now.
        for (k, w) in &wanted {
            let present = lsp.inputs[*k].label.filter(|x| lsp.labels.iter().any(|(label, _)| label == x));
            if let (Some(Wanted::Entry(entry)), Some(label)) = (w, present) {
                match labels.iter().find(|(x, _)| *x == label) {
                    None => labels.push((label, *entry)),
                    Some((_, e)) if e != entry => continue,
                    Some(_) => {}
                }
                result.push((*k, Some(label)));
            }
        }
        let mut is_short = false;
        for (k, w) in wanted {
            if result.iter().any(|(x, _)| *x == k) {
                continue;
            }
            let label = match w {
                None => None,
                Some(Wanted::Null(label)) => Some(label),
                Some(Wanted::Entry(entry)) => {
                    let with = |all: &[(u32, Entry)]| all.iter().find(|(_, e)| *e == entry).map(|(l, _)| *l);
                    let shared = with(&labels);
                    // One whose input has just gone can be taken over.
                    let label = shared.or_else(|| with(&lsp.labels)).or_else(|| outside.new_label());
                    is_short |= label.is_none();
                    labels.extend(label.filter(|_| shared.is_none()).map(|label| (label, entry)));
                    label
                }
            };
            result.push((k, label));
        }
        self.set_entries(l, labels);
        for (k, label) in result {
            self.set_label(l, k, label, tear);
        }
        if is_short {
            self.report(Report::NoLabels);
            self.refuse_inputs_without_label(l);
        }
    }
    /// Tell the outside about labels and entries.
    fn set_entries(&mut self, l: u32, labels: SmallVec<[(u32, Entry); 1]>) {
        let rest = self.options.label_rest;
        let Some(lsp) = self.lsps.get_mut(l) else { return };
        let (session, sender) = (lsp.session, lsp.sender);
        let old = std::mem::replace(&mut lsp.labels, labels);
        for (label, entry) in lsp.labels.iter().filter(|x| !old.contains(x)) {
            self.actions.push_back(Action::Entry { label: *label, session, sender, entry: Some(*entry) });
        }
        for (label, _) in old.iter().filter(|(label, _)| !lsp.labels.iter().any(|(x, _)| x == label)) {
            self.actions.push_back(Action::Entry { label: *label, session, sender, entry: None });
            self.actions.push_back(Action::FreeLabel { label: *label, rest });
        }
    }
    /// Tell the outside about all entries again.
    pub fn repeat_entries(&mut self) {
        let Speaker { lsps, actions, .. } = self;
        for (_, lsp) in lsps.iter() {
            let (session, sender) = (lsp.session, lsp.sender);
            let entry =
                |(label, e): &(u32, Entry)| Action::Entry { label: *label, session, sender, entry: Some(*e) };
            actions.extend(lsp.labels.iter().map(entry));
        }
    }
    /// The previous hop gets this label, or hears that it cannot use the last one any more.
    fn set_label(&mut self, l: u32, i: usize, label: Option<u32>, tear: &Objects<'_>) {
        let Some(lsp) = self.lsps.get_mut(l) else { return };
        let style = lsp.reservation_of(i).map(|(_, r)| r.style);
        let input = &mut lsp.inputs[i];
        let old = std::mem::replace(&mut input.label, label);
        let Some(from) = input.from.filter(|_| old != label) else { return };
        match (label, style) {
            (Some(_), Some(style)) => {
                input.style = style;
                self.mark(Side { lsp: l, is_output: false }, from.neighbor, true);
            }
            _ => {
                // A message which waits is not true any more.
                (input.timing.refresh, input.timing.ticket) = (Btime::INFINITY, 0);
                self.send_resv_tear(l, i, tear);
            }
        }
    }
    /// Nobody before us can use the LSP any more.
    pub(super) fn withdraw(&mut self, l: u32) {
        let inputs = self.lsps.get(l).map_or(0, |lsp| lsp.inputs.len());
        for i in 0..inputs {
            if self.lsps.get(l).is_some_and(|lsp| lsp.inputs[i].label.is_some()) {
                self.send_resv_tear(l, i, &Objects::default());
            }
        }
    }
    /// ResvTear for one input whose router has heard of the reservation. Others which share it may need less
    /// now.
    pub(super) fn send_resv_tear(&mut self, l: u32, i: usize, passed: &Objects<'_>) {
        let input = self.lsps.get_mut(l).and_then(|lsp| lsp.inputs.get_mut(i));
        if !input.is_some_and(|i| std::mem::take(&mut i.timing.is_known)) {
            return;
        }
        let Some(lsp) = self.lsps.get(l) else { return };
        let input = &lsp.inputs[i];
        let (Some(from), session) = (input.from, lsp.session) else { return };
        let Some(to) = self.neighbors.get(from.neighbor).map(|n| n.address) else { return };
        let Some(us) = self.our_hop(from.neighbor) else { return };
        let (flow, sender) = (ended_flow(), lsp.sender);
        let filter = Filter { flow: &flow, sender, label: None, record: None, passed: Objects::default() };
        let message = ResvTear {
            ttl: TTL,
            session,
            hop: RsvpHop { address: us.address, handle: from.hop.handle },
            passed: passed.clone(),
            style: input.style,
            filters: vec![filter],
        };
        let (message, style, ended) = (message.encode(), input.style, lsp.sender);
        let datagram = self.direct(to, None, TTL, &message);
        self.send_tear(datagram);
        if style == Style::Shared {
            self.mark_sharer(&session, from.neighbor, |lsp| lsp.sender != ended);
        }
    }
    /// Send the common Resv of a session to a previous hop again. One of these members is enough, as the
    /// message has all of them.
    pub(super) fn mark_sharer(&mut self, session: &Session, n: u32, is_meant: impl Fn(&Lsp) -> bool) {
        let is_there = |lsp: &Lsp| lsp.input_from(n).is_some_and(|i| lsp.inputs[i].label.is_some());
        let member = self.members(session).find(|(_, lsp)| is_there(lsp) && is_meant(lsp)).map(|(l, _)| l);
        if let Some(l) = member {
            self.mark(Side { lsp: l, is_output: false }, n, true);
        }
    }

    // Errors

    fn refuse_inputs_without_label(&mut self, l: u32) {
        let Some(lsp) = self.lsps.get(l) else { return };
        let without = |i: &usize| {
            lsp.inputs[*i].label.is_none()
                && lsp.inputs[*i].from.is_some()
                && lsp.reservation_of(*i).is_some()
        };
        for i in (0..lsp.inputs.len()).filter(without).collect::<Vec<_>>() {
            self.send_path_err(l, i, Error::NO_LABEL, &Objects::default());
        }
    }
    /// Try again to get labels which were missing. Refreshed states call this.
    pub(super) fn complete(&mut self, now: Btime, outside: &mut dyn Outside, l: u32) {
        let lacks = |i: &Input| i.from.is_some() && i.label.is_none();
        let is_short = |lsp: &Lsp| {
            let mut inputs = lsp.inputs.iter().enumerate();
            inputs.any(|(k, i)| lacks(i) && lsp.reservation_of(k).is_some())
        };
        if self.lsps.get(l).is_some_and(is_short) {
            self.update(now, outside, l, &Objects::default());
        }
    }
    /// PathErr about a state, from us.
    pub(super) fn send_path_err(&mut self, l: u32, i: usize, error: Error, passed: &Objects<'_>) {
        let Some(input) = self.lsps.get(l).and_then(|lsp| lsp.inputs.get(i)) else { return };
        let hop = input.from.and_then(|f| self.our_hop(f.neighbor));
        let node = hop.map_or(self.options.router, |h| h.address);
        self.forward_path_err(l, i, ErrorSpec { node, flags: 0, error }, passed);
    }
    /// PathErr for one input. For a tunnel of ours, it has arrived.
    pub(super) fn forward_path_err(&mut self, l: u32, i: usize, error: ErrorSpec, passed: &Objects<'_>) {
        let Some(lsp) = self.lsps.get(l) else { return };
        let Some(input) = lsp.inputs.get(i) else { return };
        let Some(from) = input.from else {
            return self.news.push_back((lsp.session.tunnel, lsp.sender.lsp, News::End(Cause::Error(error))));
        };
        let mut traffic = Objects::new(&input.content.traffic);
        input.content.adspec.iter().for_each(|a| traffic.push(a));
        let (session, sender, passed) = (lsp.session, lsp.sender, passed.clone());
        let message = PathErr { ttl: TTL, session, error, passed, sender, traffic };
        let message = message.encode();
        if let Some(to) = self.neighbors.get(from.neighbor).map(|n| n.address) {
            self.send_answer(to, &message);
        }
    }
    /// The LSP cannot go on from this input: tell it to the routers before us and forget the input (RFC 5711
    /// 2.1). [`Self::update`] has to follow.
    pub(super) fn fail_input(&mut self, now: Btime, l: u32, i: usize, error: Error, passed: &Objects<'_>) {
        self.send_path_err(l, i, error, passed);
        if self.lsps.get(l).is_some_and(|lsp| lsp.inputs.get(i).is_some_and(|i| i.label.is_some())) {
            self.send_resv_tear(l, i, &Objects::default());
        }
        self.remove_input(now, l, i);
    }
}
