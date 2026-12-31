//! Messages which come down the path from the ingress: Path and PathTear (RFC 2205 3.1.3 and 3.1.5, RFC
//! 3209 3.1), and PathErr which goes back to it (3.1.7).

use super::*;

/// Longest time between messages which is respected in the calculation of lifetimes, in milliseconds. The
/// field has 32 bits, and a state without an end would never be cleaned up.
const MAX_PERIOD: u32 = 24 * 3600 * 1000;

/// Errors and confirmations of others about an LSP which are sent on in one second.
const MAX_FORWARDED: u8 = 5;

impl Speaker {
    /// How long a state lives after a message with this time between messages (RFC 2205 3.7): (K + 0.5) *
    /// 1.5 * R.
    pub(super) fn lifetime(&self, iface: u32, refresh: u32) -> Btime {
        let Some(i) = self.ifaces.get(&iface) else { return Btime::ZERO };
        // Nobody can keep a state alive which expires at once.
        let period = match refresh {
            0 => i.refresh,
            r => Btime::millis(r.min(MAX_PERIOD).into()),
        };
        period * (2 * i64::from(i.keep) + 1) * 3 / 4
    }

    pub(super) fn receive_path(&mut self, now: Btime, outside: &mut dyn Outside, at: &Arrival, p: &Path<'_>) {
        let origin = NextHop { iface: at.iface, address: p.hop.address };
        let expires = now + self.lifetime(at.iface, p.refresh);
        // A router takes one from the TTL (RFC 2209 2, "PATH REFRESH").
        let ttl = at.ttl.saturating_sub(1);
        let known = self.find(&p.session, &p.sender).and_then(|l| {
            let n = self.neighbors.find(&origin)?;
            Some((l, n, self.lsps.get(l)?.input_from(n)?))
        });
        let old = known.and_then(|(l, _, i)| self.lsps.get(l)?.inputs.get(i));
        let is_same = old.is_some_and(|i| i.from.is_some_and(|f| f.hop == p.hop) && i.content.is(p, ttl));
        if let (Some((l, n, _)), true) = (known, is_same) {
            self.prolong(Side { lsp: l, is_output: false }, n, expires);
            return self.complete(now, outside, l);
        }
        // The same route leads to the same router as long as nothing is said about a change of ways.
        let present = old.filter(|i| i.content.route.as_deref() == p.route).map(|i| Decision {
            next: i.next,
            route: i.next_route.as_deref().map(Into::into),
            asked: i.asked,
        });
        // What Resv has from Path. After a change, the previous hop gets another one at once (RFC 2205 3.6, RFC
        // 2209 2).
        let needs_resv = old.is_some_and(|i| {
            i.from.is_some_and(|f| f.hop != p.hop)
                || i.content.record.is_some() != p.record.is_some()
                || i.content.attribute.as_deref() != p.attribute
        });
        match self.check_path(outside, at, p, known.map(|(_, _, i)| i), present) {
            Ok(d) => {
                let neighbor = self.need_neighbor(origin);
                let input = Input {
                    from: Some(Origin { neighbor, hop: p.hop }),
                    content: Content::of(p, ttl),
                    timing: Timing::until(expires),
                    next: d.next,
                    next_route: d.route.map(Into::into),
                    asked: d.asked,
                    before: None,
                    label: None,
                    style: Style::Fixed,
                    quiet_until: Btime::ZERO,
                };
                let l = self.need_lsp(p.session, p.sender);
                self.put_input(now, l, input);
                self.update(now, outside, l, &Objects::default());
                let Some(lsp) = self.lsps.get(l) else { return };
                let has_label = lsp.input_from(neighbor).is_some_and(|i| lsp.inputs[i].label.is_some());
                if lsp.chosen(d.next) == Some(lsp.inputs.len() - 1) {
                    self.mark_output(l, d.next);
                }
                if needs_resv && has_label {
                    self.mark(Side { lsp: l, is_output: false }, neighbor, true);
                }
            }
            // What this router has said before stays valid until it is not repeated any more. The ingress
            // hears the error and decides (RFC 2205 3.1.7, RFC 3209 4.4.4).
            Err(bad) => self.refuse_path(at, p, bad),
        }
    }

    fn check_path<'a>(
        &mut self,
        outside: &mut dyn Outside,
        at: &Arrival,
        p: &Path<'a>,
        own: Option<usize>,
        present: Option<Decision>,
    ) -> Result<Decision, BadRoute<'a>> {
        if at.ttl < p.ttl {
            // A router without RSVP has forwarded it (RFC 2205 3.8, RFC 3209 4.2.5).
            return Err(Error::NOT_CAPABLE.into());
        }
        if self.is_ours(p.sender.address) || p.record.is_some_and(|r| self.has_us(r)) {
            return Err(Error::LOOP.into());
        }
        let sharers = self.sessions.get(&p.session).map_or(0, |all| all.len());
        let is_full = self.foreign >= self.options.max_lsps || sharers >= self.options.max_per_session;
        if own.is_none() && is_full {
            self.report(Report::TooMany);
            return Err(Error::QUOTA.into());
        }
        if size_of_path(p) > MAX_KEPT {
            return Err(Error::SYSTEM.into());
        }
        let previous = NextHop { iface: at.iface, address: p.hop.address };
        let d = match present {
            Some(d) => d,
            None => self.follow(outside, p.session.endpoint, p.route, Some(previous), None)?,
        };
        let lsp = self.find(&p.session, &p.sender).and_then(|l| self.lsps.get(l));
        if lsp.is_some_and(|lsp| lsp.clashes(&d, own)) {
            return Err(Error::LOOP.into());
        }
        match d.next {
            Next::Egress if !matches!(p.l3pid, 0 | L3_IP4 | L3_IP6) => Err(Error::BAD_L3PID.into()),
            Next::Egress => Ok(d),
            Next::Hop(hop) => {
                // What is on this link already is not asked for again.
                let known = own.zip(lsp).map(|(i, lsp)| &lsp.inputs[i]);
                let wants_the_same = |i: &Input| {
                    let c = &i.content;
                    i.next == d.next && *c.traffic == *p.traffic && c.attribute.as_deref() == p.attribute
                };
                if !known.is_some_and(wants_the_same) {
                    let attribute = p.attribute.and_then(Attribute::parse).unwrap_or(Attribute::NONE);
                    let demand = check_demand(hop.iface, p.session, p.sender, p.traffic, &attribute);
                    outside.admit(&demand)?;
                }
                Ok(d)
            }
        }
    }
    /// One of our addresses is in a recorded route (RFC 3209 4.4.4).
    pub(super) fn has_us(&self, record: &[u8]) -> bool {
        let mut records = Records::new(record).into_iter().flatten();
        records.any(|r| matches!(r, Record::Address { address, .. } if self.is_ours(address)))
    }
    /// Find the next router. `previous` is where the Path came from, `None` for one of ours. Among equal ways, the
    /// `present` one goes first.
    pub(super) fn follow<'a>(
        &self,
        outside: &mut dyn Outside,
        endpoint: Ip4,
        route: Option<&'a [u8]>,
        previous: Option<NextHop>,
        present: Option<Next>,
    ) -> Result<Decision, BadRoute<'a>> {
        let is_usable = |hop: &NextHop| {
            let neighbor = self.neighbors.find(hop).and_then(|n| self.neighbors.get(n));
            self.ifaces.contains_key(&hop.iface)
                && Some(*hop) != previous
                && neighbor.is_none_or(|n| !n.is_down())
        };
        let is_ours = |p: &Prefix| {
            let first = self.addresses.partition_point(|a| *a < p.address);
            self.addresses.get(first).is_some_and(|a| p.contains(*a))
        };
        let mut way = |to: Prefix, ask: Ask| {
            let mut hops = match ask {
                Ask::Neighbor => outside.neighbors(to),
                Ask::Perhaps if outside.is_far(to) => return None,
                Ask::Perhaps | Ask::Way => outside.ways(to),
            };
            hops.retain(|h| is_usable(h));
            hops.iter().find(|h| Some(Next::Hop(**h)) == present).or(hops.first()).copied()
        };
        Position { endpoint, is_ingress: previous.is_none(), is_ours: &is_ours, way: &mut way }.follow(route)
    }

    /// PathErr about a message, with the descriptor of its sender (RFC 2205 3.1.7).
    fn refuse_path(&mut self, at: &Arrival, p: &Path<'_>, bad: BadRoute<'_>) {
        let Some(node) = self.ifaces.get(&at.iface).map(|i| i.address) else { return };
        let route = bad.rest.map(explicit_route).unwrap_or_default();
        let mut traffic = Objects::new(p.traffic);
        p.adspec.into_iter().for_each(|a| traffic.push(a));
        let message = PathErr {
            ttl: TTL,
            session: p.session,
            error: ErrorSpec { node, flags: 0, error: bad.error },
            passed: Objects::new(&route),
            sender: p.sender,
            traffic,
        };
        let message = message.encode();
        self.send_answer(NextHop { iface: at.iface, address: p.hop.address }, message);
    }

    /// Routers behind us hear it, unless another previous hop still wants the LSP (RFC 2205 3.1.5).
    pub(super) fn receive_path_tear(
        &mut self,
        now: Btime,
        outside: &mut dyn Outside,
        at: &Arrival,
        t: &PathTear<'_>,
    ) {
        let from = self.neighbors.find(&NextHop { iface: at.iface, address: t.hop.address });
        let (Some(l), Some(n)) = (self.find(&t.session, &t.sender), from) else { return };
        if let Some(i) = self.lsps.get(l).and_then(|lsp| lsp.input_from(n)) {
            self.remove_input(now, l, i);
            self.update(now, outside, l, &t.passed);
        }
    }

    /// Routers on the way do not change their states (RFC 5711 2.2). Only a new way which fails while the
    /// old one still works is our own matter.
    pub(super) fn receive_path_err(
        &mut self,
        now: Btime,
        outside: &mut dyn Outside,
        at: &Arrival,
        e: &PathErr<'_>,
    ) {
        let Some(l) = self.find(&e.session, &e.sender) else { return };
        let Some(lsp) = self.lsps.get(l) else { return };
        let from = Next::Hop(at.sender());
        let is_present = lsp.output(from).is_some();
        if !is_present && self.neighbors.find(&at.sender()).is_some() {
            // Packets do not go there any more, or not when the new way is ready. The error is late.
            return;
        }
        if e.error.error.is_fatal() && self.go_back(now, outside, l) {
            return;
        }
        // The error is about the Path which was sent there. While routes change, an LSP can have other
        // inputs, and their routers would end what still works, or send the error round and round. One which
        // has used an address that we do not know may mean any of them.
        let Some(lsp) = self.lsps.get(l) else { return };
        let concerned: Vec<usize> = match is_present {
            true => lsp.chosen(from).into_iter().collect(),
            false => (0..lsp.inputs.len()).collect(),
        };
        // The state is still here, whatever the routers behind us have done.
        let error = ErrorSpec { flags: e.error.flags & !ErrorSpec::STATE_REMOVED, ..e.error };
        if self.may_forward(now, l) {
            concerned.into_iter().for_each(|i| self.forward_path_err(l, i, error, &e.passed));
        }
    }
    /// A loop of states, which can exist for a moment, must not become a storm of errors and confirmations.
    pub(super) fn may_forward(&mut self, now: Btime, l: u32) -> bool {
        let Some(lsp) = self.lsps.get_mut(l) else { return false };
        let second = now.to_s() as u32;
        let (last, count) = lsp.forwarded;
        lsp.forwarded = (second, if last == second { count.saturating_add(1) } else { 1 });
        lsp.forwarded.1 <= MAX_FORWARDED
    }
}

/// The question whether an LSP would have enough bandwidth.
pub(super) fn check_demand(
    iface: u32,
    session: Session,
    sender: Sender,
    traffic: &[u8],
    a: &Attribute<'_>,
) -> Demand {
    let bandwidth = Bucket::parse(traffic).map_or(0.0, |b| b.rate);
    Demand { iface, session, sender, bandwidth, setup: a.setup, hold: a.hold, stage: Stage::Check }
}
