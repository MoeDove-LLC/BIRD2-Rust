//! Messages which come back from the egress: Resv and ResvTear (RFC 2205 3.1.4 and 3.1.6, RFC 3209 3.2), and
//! those which go down to it: ResvErr (3.1.8, 3.5) and ResvConf (3.1.9).

use super::*;

impl Speaker {
    pub(super) fn receive_resv(&mut self, now: Btime, outside: &mut dyn Outside, at: &Arrival, m: &Resv<'_>) {
        if !self.sessions.contains_key(&m.session) {
            return self.refuse_resv(at, m, &m.filters, Error::NO_PATH, 0);
        }
        if let Some(e) = self.conflict(m) {
            return self.refuse_resv(at, m, &m.filters, e, 0);
        }
        let mut is_known = false;
        let mut refused: Vec<((Error, u8), Vec<Filter<'_>>)> = vec![];
        for f in &m.filters {
            let Err(reason) = self.reserve(now, outside, at, m, f) else {
                is_known = true;
                continue;
            };
            is_known |= reason.0 != Error::NO_SENDER;
            match refused.iter_mut().find(|(r, _)| *r == reason) {
                Some((_, all)) => all.push(f.clone()),
                None => refused.push((reason, vec![f.clone()])),
            }
        }
        for ((error, flags), filters) in refused {
            // Unknown senders beside known ones do not matter for a shared reservation (RFC 2209 2).
            if error != Error::NO_SENDER || m.style == Style::Fixed || !is_known {
                self.refuse_resv(at, m, &filters, error, flags);
            }
        }
    }
    /// Another style than that of the session, or another service than that of LSPs which share the
    /// reservation.
    fn conflict(&self, m: &Resv<'_>) -> Option<Error> {
        let existing = self.some_reservation(&m.session, |_| true)?;
        if existing.style != m.style {
            return Some(Error::style_conflict(existing.style.bits()));
        }
        if m.style == Style::Fixed {
            return None;
        }
        let other = self.some_reservation(&m.session, |s| m.filters.iter().all(|f| f.sender != *s))?;
        let (old, new) = (Flow::parse(&other.flow)?, Flow::parse(m.filters.first()?.flow)?);
        old.merge(&new).is_none().then_some(Error::SERVICE_CONFLICT)
    }
    /// ResvErr about a message. It has one flow descriptor (RFC 2205 3.1.8).
    fn refuse_resv(&mut self, at: &Arrival, m: &Resv<'_>, filters: &[Filter<'_>], error: Error, flags: u8) {
        let Some(node) = self.ifaces.get(&at.iface).map(|i| i.address) else { return };
        let parts = match m.style {
            Style::Shared => vec![filters],
            Style::Fixed => filters.chunks(1).collect(),
        };
        for part in parts {
            let message = ResvErr {
                ttl: TTL,
                session: m.session,
                hop: RsvpHop { address: node, handle: m.hop.handle },
                error: ErrorSpec { node, flags, error },
                passed: Objects::default(),
                style: m.style,
                filters: part.iter().map(|f| bare_filter(f.flow, f.sender)).collect(),
            };
            let message = message.encode();
            self.send_answer(NextHop { iface: at.iface, address: m.hop.address }, message);
        }
    }

    /// The output of an LSP to which a message of the next router belongs. It returns our handle. Others
    /// may have something else there, so the address counts, too.
    fn output_of(&self, l: u32, at: &Arrival, from: &RsvpHop) -> Option<usize> {
        let lsp = self.lsps.get(l)?;
        let hop = NextHop { iface: at.iface, address: from.address };
        let by_handle = from.handle.checked_sub(1).and_then(|n| lsp.output_to(n));
        by_handle.or_else(|| lsp.outputs.iter().position(|o| o.next() == Next::Hop(hop)))
    }

    /// Process one sender of Resv. An error has flags for its object.
    fn reserve(
        &mut self,
        now: Btime,
        outside: &mut dyn Outside,
        at: &Arrival,
        m: &Resv<'_>,
        f: &Filter<'_>,
    ) -> Result<(), (Error, u8)> {
        let l = self.find(&m.session, &f.sender).ok_or((Error::NO_SENDER, 0))?;
        let o = self.output_of(l, at, &m.hop).ok_or((Error::NO_SENDER, 0))?;
        let expires = now + self.lifetime(at.iface, m.refresh);
        let Some(output) = self.lsps.get_mut(l).and_then(|lsp| lsp.outputs.get_mut(o)) else {
            return Err((Error::NO_SENDER, 0));
        };
        let Some(to) = output.to else { return Err((Error::NO_SENDER, 0)) };
        if output.reservation.as_ref().is_some_and(|r| r.is(m, f)) {
            output.timing.expires = expires;
            self.complete(now, outside, l);
            return Ok(());
        }
        let has_one = output.reservation.is_some();
        self.check_filter(m, f).map_err(|e| (e, 0))?;
        if f.record.is_some_and(|r| self.has_us(r)) {
            // A loop, which nobody is told (RFC 3209 4.4.4).
            return Ok(());
        }
        let admitted = self.admit(outside, l, to.hop.iface, m.style, f.flow);
        let side = Side { lsp: l, is_output: true };
        if let (Err(e), true) = (admitted, has_one) {
            // The older reservation stays when there is no space for more, and the next router still wants it
            // (RFC 2205 3.1.8, RFC 2209 2).
            if let Some(timing) = self.lsps.get_mut(l).and_then(|lsp| lsp.timing(true, to.neighbor)) {
                timing.expires = expires;
            }
            self.hurry(side, to.neighbor);
            return Err((e, ErrorSpec::IN_PLACE));
        }
        admitted.map_err(|e| (e, 0))?;
        if let Some(output) = self.lsps.get_mut(l).and_then(|lsp| lsp.outputs.get_mut(o)) {
            output.reservation = Some(Box::new(Reservation::of(m, f)));
            output.timing.expires = expires;
        }
        self.hurry(side, to.neighbor);
        self.mark_inputs(l, Next::Hop(to.hop));
        self.update(now, outside, l, &Objects::default());
        self.confirm_here(l);
        Ok(())
    }
    fn check_filter(&self, m: &Resv<'_>, f: &Filter<'_>) -> Result<(), Error> {
        match f.label {
            Some(EXPLICIT_NULL | EXPLICIT_NULL6 | IMPLICIT_NULL | FIRST_LABEL..=LAST_LABEL) => {}
            _ => return Err(Error::BAD_LABEL),
        }
        Flow::check(f.flow)?;
        if size_of_filter(f, &m.passed) > MAX_KEPT {
            return Err(Error::SYSTEM);
        }
        Ok(())
    }
    fn admit(
        &self,
        outside: &mut dyn Outside,
        l: u32,
        iface: u32,
        style: Style,
        flow: &[u8],
    ) -> Result<(), Error> {
        let Some(lsp) = self.lsps.get(l) else { return Ok(()) };
        let content = lsp.inputs.last().map(|i| &i.content);
        let a = content.map_or(Attribute::NONE, Content::attribute);
        let bandwidth = Flow::parse(flow).map_or(0.0, |f| f.bandwidth());
        outside.admit(&Demand {
            iface,
            session: lsp.session,
            sender: lsp.sender,
            bandwidth,
            setup: a.setup,
            hold: a.hold,
            stage: Stage::Reserve(style),
        })
    }

    pub(super) fn receive_resv_tear(
        &mut self,
        now: Btime,
        outside: &mut dyn Outside,
        at: &Arrival,
        t: &ResvTear<'_>,
    ) {
        for f in &t.filters {
            let Some(l) = self.find(&t.session, &f.sender) else { continue };
            let Some(o) = self.output_of(l, at, &t.hop) else { continue };
            let reservation = self.lsps.get(l).and_then(|lsp| lsp.outputs[o].reservation.as_deref());
            // It has to come from where the reservation came from, with the same handle.
            if reservation.is_some_and(|r| r.style == t.style && r.from == t.hop) {
                self.end_reservation(outside, l, o);
                self.update(now, outside, l, &t.passed);
            }
        }
    }

    pub(super) fn receive_resv_err(&mut self, now: Btime, e: &ResvErr<'_>) {
        let mut refused = None;
        for f in &e.filters {
            let Some(l) = self.find(&e.session, &f.sender) else { continue };
            let flow = Flow::parse(f.flow);
            let Some(lsp) = self.lsps.get(l) else { continue };
            let from = |i: &Input| i.from.is_some_and(|x| x.hop.address == e.hop.address);
            let Some(i) = lsp.inputs.iter().position(from) else { continue };
            let (Some(origin), next) = (lsp.inputs[i].from, lsp.inputs[i].next) else { continue };
            match next {
                Next::Egress => self.error_at_egress(l, e.error.error),
                Next::Hop(_) if self.may_forward_error(now, l) => self.forward_resv_err(l, i, e, f, flow),
                Next::Hop(_) => {}
            }
            refused = flow.map(|flow| (origin.neighbor, flow));
        }
        if let Some((n, flow)) = refused.filter(|_| e.error.error.is_admission() && e.style == Style::Shared)
        {
            self.blockade(now, &e.session, n, flow);
        }
    }
    /// The router before us has no space for this flowspec (RFC 2205 3.5). It was the largest one of all LSPs
    /// which share the reservation, whichever of them are in the message. So those which want as much
    /// have to wait, and smaller ones are tried without them at once.
    ///
    /// What is tried next is always smaller than what was refused, and an error which says nothing new causes
    /// no message. Otherwise two routers would send the same Resv and ResvErr for ever.
    fn blockade(&mut self, now: Btime, session: &Session, n: u32, flow: Flow) {
        let iface = self.neighbors.get(n).and_then(|n| self.ifaces.get(&n.address.iface));
        let until = now + iface.map_or(Btime::ZERO, |i| i.refresh * self.options.blockade.into());
        let members: Vec<u32> =
            self.members(session).filter(|(_, lsp)| lsp.input_from(n).is_some()).map(|(l, _)| l).collect();
        let mut is_new = false;
        for l in members {
            let Some(lsp) = self.lsps.get_mut(l) else { continue };
            match lsp.blockade.as_deref_mut().filter(|b| now < b.until) {
                // A smaller one was refused already.
                Some(b) if flow.is_greater(&b.flow) => {}
                Some(b) if !b.flow.is_greater(&flow) => b.until = until,
                _ => {
                    lsp.blockade = Some(Box::new(Blockade { flow, until }));
                    is_new = true;
                }
            }
        }
        if is_new {
            self.mark_sharer(session, n, |lsp| !lsp.is_blockaded(now));
        }
    }
    /// Our reservation did not reach the ingress. Only one kind of error has an answer (RFC 3209 4.4.3).
    fn error_at_egress(&mut self, l: u32, error: Error) {
        if error == Error::RECORD_TOO_LARGE {
            let inputs = self.lsps.get(l).map_or(0, |lsp| lsp.inputs.len());
            (0..inputs)
                .for_each(|i| self.send_path_err(l, i, Error::RECORD_NOTIFICATION, &Objects::default()));
        }
    }
    /// The routers behind us have sent a recorded route which is too large for a message to this input.
    pub(super) fn record_refused(&mut self, l: u32, i: usize) {
        let Some(lsp) = self.lsps.get(l) else { return };
        if lsp.inputs[i].next == Next::Egress {
            return self.send_path_err(l, i, Error::RECORD_NOTIFICATION, &Objects::default());
        }
        let hop = lsp.reservation_of(i).and_then(|(o, _)| self.our_hop(o.to?.neighbor));
        let node = hop.map_or(self.options.router, |h| h.address);
        let error = ErrorSpec { node, flags: 0, error: Error::RECORD_TOO_LARGE };
        self.send_resv_err(l, i, error, None, &Objects::default());
    }
    fn forward_resv_err(&mut self, l: u32, i: usize, e: &ResvErr<'_>, f: &Filter<'_>, flow: Option<Flow>) {
        let Some((_, r)) = self.lsps.get(l).and_then(|lsp| lsp.reservation_of(i)) else { return };
        let is_in_place = e.error.error.is_admission() && e.error.flags & ErrorSpec::IN_PLACE != 0;
        let is_innocent = || {
            let own = Flow::parse(&r.flow);
            flow.zip(own).is_some_and(|(refused, own)| refused.is_greater(&own))
        };
        if is_in_place && is_innocent() {
            return;
        }
        self.send_resv_err(l, i, e.error, Some(f.flow), &e.passed);
    }
    /// ResvErr to the router which has made the reservation of an input, about this flowspec or its own.
    fn send_resv_err(
        &mut self,
        l: u32,
        i: usize,
        error: ErrorSpec,
        flow: Option<&[u8]>,
        passed: &Objects<'_>,
    ) {
        let Some(lsp) = self.lsps.get(l) else { return };
        let Some((to, r)) = lsp.reservation_of(i).and_then(|(o, r)| Some((o.to?, r))) else { return };
        let Some(hop) = self.our_hop(to.neighbor) else { return };
        let to = NextHop { iface: to.hop.iface, address: r.from.address };
        let message = ResvErr {
            ttl: TTL,
            session: lsp.session,
            hop,
            error,
            passed: passed.clone(),
            style: r.style,
            filters: vec![bare_filter(flow.unwrap_or(&r.flow), lsp.sender)],
        };
        let message = message.encode();
        self.send_answer(to, message);
    }

    /// The reservation has reached its end here, and its receiver wants to know that (RFC 2205 3.1.9).
    fn confirm_here(&mut self, l: u32) {
        let Some(lsp) = self.lsps.get_mut(l) else { return };
        if !lsp.inputs.iter().any(|i| i.from.is_none()) {
            return;
        }
        let output = lsp.outputs.iter_mut().find(|o| !o.is_leaving);
        let Some((to, r)) = output.and_then(|o| Some((o.to?, o.reservation.as_deref_mut()?))) else { return };
        if let Some(receiver) = r.confirm.take() {
            self.send_confirmation(l, to.hop, receiver);
        }
    }
    pub(super) fn send_confirmation(&mut self, l: u32, to: NextHop, receiver: Ip4) {
        let Some(lsp) = self.lsps.get(l) else { return };
        let output = lsp.output(Next::Hop(to)).map(|o| &lsp.outputs[o]);
        let Some(r) = output.and_then(|o| o.reservation.as_deref()) else { return };
        let node = self.options.router;
        let message = ResvConf {
            ttl: TTL,
            session: lsp.session,
            error: ErrorSpec { node, flags: 0, error: Error::CONFIRMATION },
            confirm: receiver,
            passed: Objects::default(),
            style: r.style,
            filters: vec![bare_filter(&r.flow, lsp.sender)],
        };
        let message = message.encode();
        let datagram = self.alert(to, node, receiver, TTL, &message);
        self.send(datagram);
    }
    /// Send it on to the router which waits for it. We never ask for one.
    pub(super) fn receive_resv_conf(&mut self, c: &ResvConf<'_>) {
        if self.is_ours(c.confirm) {
            return;
        }
        for f in &c.filters {
            let Some(lsp) = self.find(&c.session, &f.sender).and_then(|l| self.lsps.get(l)) else { continue };
            let Some(to) = lsp.outputs.iter().find(|o| !o.is_leaving).and_then(|o| o.to) else { continue };
            let filters = vec![bare_filter(f.flow, f.sender)];
            let message = ResvConf { ttl: TTL, filters, ..c.clone() }.encode();
            let datagram = self.alert(to.hop, self.options.router, c.confirm, TTL, &message);
            self.send(datagram);
        }
    }
}

/// A sender with a flowspec only, as in all messages but Resv.
fn bare_filter(flow: &[u8], sender: Sender) -> Filter<'_> {
    Filter { flow, sender, label: None, record: None, passed: Objects::default() }
}
