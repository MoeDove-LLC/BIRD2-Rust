//! Messages of neighbors about addresses and labels: RFC 5036 3.5.5 to 3.5.11 and appendix A.1.1 to A.1.5
//! and A.1.8 to A.1.12, for unsolicited labels, independent control and liberal retention.

use super::*;
use crate::exchange::{Extra, Learned};

/// So many addresses of a neighbor are kept.
const MAX_ADDRESSES: usize = 1 << 14;
/// Unknown TLVs of a mapping, which are passed on, are dropped when they are longer.
const MAX_UNKNOWN: usize = 64;
/// Without new labels for this time, the first ones are complete (RFC 5919 4.1).
pub(super) const COMPLETE_TIME: Btime = Btime::secs(60);

impl Speaker {
    pub(super) fn process(&mut self, now: Btime, n: u32, m: Message) {
        // Status for an answer to this message.
        let (message, kind) = (m.id, m.body.kind());
        let about = |status| Event { status, message, kind };
        match m.body {
            Body::Address(a) if a.family == Family::Ip4 => self.receive_addresses(n, a),
            Body::Address(_) => self.notify(n, about(Status::UNSUPPORTED_FAMILY)),
            Body::Label(l) if !is_ip4(&l.fec) => self.notify(n, about(Status::UNSUPPORTED_FAMILY)),
            Body::Label(l) => match l.kind {
                LabelKind::Mapping => self.receive_mapping(now, n, about(Status::LOOP_DETECTED), l),
                LabelKind::Request => {
                    if let Err(status) = self.receive_request(n, m.id, l) {
                        self.notify(n, about(status));
                    }
                }
                LabelKind::Withdraw => self.receive_withdraw(n, l),
                LabelKind::Release => self.receive_release(n, l),
                LabelKind::Abort => self.receive_abort(n, l),
            },
            Body::Notification(e) => self.receive_notification(now, n, &e),
            Body::Hello(_) | Body::Init(_) | Body::KeepAlive | Body::Capability(_) => {}
        }
    }

    pub(super) fn push(&mut self, n: u32, body: &Body) {
        let conn = self.neighbors.get(n).and_then(|neighbor| neighbor.conn);
        if let Some(c) = conn.and_then(|id| self.conns.get_mut(&id)) {
            c.session.push(body);
        }
    }
    pub(super) fn notify(&mut self, n: u32, event: Event) {
        self.push(n, &Body::Notification(event.into()));
    }

    fn receive_addresses(&mut self, n: u32, m: AddressMessage) {
        let Some((neighbor, db)) = self.neighbor_and_db(n) else { return };
        let mut is_full = false;
        for a in m.addresses {
            if m.withdraw {
                // Both are fine: an address which was never announced, and one announced twice.
                neighbor.old_addresses.remove(&a);
                if neighbor.addresses.remove(&a) {
                    db.remove_owner(a, n);
                }
            } else if neighbor.addresses.len() < MAX_ADDRESSES {
                neighbor.addresses.insert(a);
                db.add_owner(a, n);
            } else {
                is_full = true;
            }
        }
        self.links_changed = true;
        if is_full {
            self.report_too_many(n);
        }
    }
    fn report_too_many(&mut self, n: u32) {
        let Some(neighbor) = self.neighbors.get_mut(n) else { return };
        if !std::mem::replace(&mut neighbor.is_excessive, true) {
            let router = neighbor.router;
            self.report(Report::TooMany { router });
        }
    }

    /// Check_Received_Attributes (RFC 5036 A.2.6). The limit of hops holds without loop detection,
    /// too (3.4.4.1).
    fn is_loop(&self, l: &LabelMessage) -> bool {
        let is_far = l.hops.is_some_and(|h| h > self.options.hop_limit);
        // A vector of the longest length cannot be passed on with our ID (3.5.3).
        let is_known = self.options.path_limit.is_some_and(|limit| {
            let path = l.path.as_deref().unwrap_or(&[]);
            path.len() >= limit.into() || path.contains(&self.options.router_id)
        });
        is_far || is_known
    }

    /// Label Mapping (RFC 5036 A.1.2). `refusal` is the status when it leads into a loop.
    fn receive_mapping(&mut self, now: Btime, n: u32, refusal: Event, l: LabelMessage) {
        let (Fec::Nets(nets), Some(label)) = (&l.fec, l.label) else { return };
        let is_loop = self.is_loop(&l);
        let Some(neighbor) = self.neighbors.get_mut(n) else { return };
        if !neighbor.is_complete {
            neighbor.complete_by = Some(now + COMPLETE_TIME);
        }
        if l.request.and_then(|id| neighbor.labels.answered(id)).is_some() && !is_loop {
            neighbor.retry_delay = MIN_RETRY;
        }
        let extra = Extra {
            path: self.options.path_limit.and(l.path).unwrap_or_default(),
            unknown: if l.unknown.len() <= MAX_UNKNOWN { l.unknown } else { vec![] },
        };
        let learned = Learned::new(label, l.hops, extra != Extra::default());
        for net in nets {
            let c = match self.db.find(net) {
                None if self.db.len() < self.options.max_classes => Some(self.db.create(net)),
                known => known,
            };
            match c {
                Some(c) if is_loop => {
                    self.refuse_label(now, n, c, net, label);
                    self.release(n, net, label, Some(refusal));
                }
                Some(c) => self.keep_label(n, c, net, learned, &extra),
                None => {
                    // As with conservative retention. We ask for the label when we need it.
                    self.release(n, net, label, None);
                    if let Some(neighbor) = self.neighbors.get_mut(n) {
                        neighbor.has_refused_more = true;
                    }
                    self.report_too_many(n);
                }
            }
        }
    }
    fn keep_label(&mut self, n: u32, c: u32, net: &NetAddr, learned: Learned, extra: &Extra) {
        let Some((neighbor, db)) = self.neighbor_and_db(n) else { return };
        let old = neighbor.labels.learned(c);
        if neighbor.labels.learn(db, c, learned, extra.clone()) && db.uses(c, n) {
            db.mark(c);
        }
        neighbor.labels.settle(db, c);
        // A label from before a restart is just replaced (RFC 3478 3.3).
        if let Some(old) = old.filter(|old| old.label() != learned.label() && !old.is_stale()) {
            self.release(n, net, old.label(), None);
        }
    }
    /// The label leads into a loop, so it cannot be kept. One which we had before was replaced by it. The
    /// neighbor may not announce it again by itself, so we have to ask when the class needs it.
    fn refuse_label(&mut self, now: Btime, n: u32, c: u32, net: &NetAddr, label: u32) {
        let Some((neighbor, db)) = self.neighbor_and_db(n) else { return };
        let old = neighbor.labels.learned(c).filter(|old| old.label() != label && !old.is_stale());
        neighbor.labels.refuse(db, c);
        neighbor.labels.forget(db, c);
        if db.uses(c, n) {
            db.mark(c);
            self.ask_later(now, n, c);
        }
        if let Some(old) = old {
            self.release(n, net, old.label(), None);
        }
    }
    fn release(&mut self, n: u32, net: &NetAddr, label: u32, event: Option<Event>) {
        let m = LabelMessage::new(LabelKind::Release, net.clone().into(), Some(label));
        self.push(n, &Body::Label(LabelMessage { event, ..m }));
    }

    /// Label Withdraw (RFC 5036 A.1.5)
    fn receive_withdraw(&mut self, n: u32, l: LabelMessage) {
        let Some((neighbor, db)) = self.neighbor_and_db(n) else { return };
        let labels = &mut neighbor.labels;
        let classes: Vec<u32> = match &l.fec {
            Fec::Nets(nets) => nets.iter().filter_map(|net| db.find(net)).collect(),
            Fec::All | Fec::Family(_) => labels.all_learned().map(|(c, _)| c).collect(),
        };
        for c in classes {
            let is_it = |old: Learned| l.label.is_none_or(|label| label == old.label());
            if labels.learned(c).is_some_and(is_it) {
                if db.uses(c, n) {
                    db.mark(c);
                }
                labels.forget(db, c);
            }
            labels.settle(db, c);
        }
        // There is always an answer, also when we do not know the label.
        self.push(n, &Body::Label(LabelMessage::new(LabelKind::Release, l.fec, l.label)));
    }

    /// Label Release (RFC 5036 A.1.4): the answer to a withdrawal, or the neighbor does not want the
    /// label.
    fn receive_release(&mut self, n: u32, l: LabelMessage) {
        let null = self.null_label();
        let Some((neighbor, db)) = self.neighbor_and_db(n) else { return };
        let labels = &mut neighbor.labels;
        let classes: Vec<u32> = match &l.fec {
            Fec::Nets(nets) => nets.iter().filter_map(|net| db.find(net)).collect(),
            Fec::All | Fec::Family(_) => labels.holds.iter().chain(labels.waits.iter()).collect(),
        };
        let refusal = l.event.filter(|e| e.status == Status::LOOP_DETECTED);
        for c in classes {
            let class = db.get(c);
            let ours = if labels.is_null.test(c) { Some(null) } else { class.and_then(|class| class.label) };
            if !labels.is_held(c) || l.label.is_some_and(|label| Some(label) != ours) {
                continue;
            }
            if labels.holds.test(c) {
                // When we have no label any more, its withdrawal is about to be sent.
                let is_announced = class.is_some_and(|class| class.announced.is_some());
                if is_announced && !refusal.is_some_and(|e| labels.is_outdated(c, e.message)) {
                    labels.released.set(c);
                }
            } else if refusal.is_none() {
                // A refusal of the mapping, which has met our withdrawal, is not the answer to it.
                labels.returned(db, c);
                // A new label may have waited for this.
                labels.pending.set(c);
                neighbor.is_dirty = true;
            }
        }
    }

    /// Label Request (RFC 5036 A.1.1). With independent control, the answer does not depend on others. An
    /// error is the reason for a refusal.
    fn receive_request(&mut self, n: u32, id: u32, l: LabelMessage) -> Result<(), Status> {
        if self.is_loop(&l) {
            return Err(Status::LOOP_DETECTED);
        }
        let net = match &l.fec {
            Fec::Nets(nets) => nets.first(),
            Fec::All | Fec::Family(_) => {
                self.send_everything_again(n);
                return Ok(());
            }
        };
        let c = net.and_then(|net| self.db.find(net));
        let has_route = |c: &u32| self.db.get(*c).is_some_and(|class| class.route != ClassRoute::None);
        let c = c.filter(has_route).ok_or(Status::NO_ROUTE)?;
        if self.db.uses(c, n) {
            // It would send packets which we send back.
            return Err(Status::LOOP_DETECTED);
        }
        if let Some((neighbor, db)) = self.neighbor_and_db(n) {
            neighbor.labels.released.clear(c);
            neighbor.labels.request(db, c, id);
            neighbor.is_dirty = true;
        }
        Ok(())
    }
    /// Answer to a typed wildcard (RFC 5918 4, RFC 5919 5.3)
    fn send_everything_again(&mut self, n: u32) {
        let Speaker { neighbors, db, conns, .. } = self;
        let Some(neighbor) = neighbors.get_mut(n) else { return };
        neighbor.labels.released.reset();
        for (c, _) in db.iter().filter(|(_, class)| class.announced.is_some()) {
            neighbor.labels.pending.set(c);
        }
        let session = neighbor.conn.and_then(|id| conns.get(&id)).map(|c| &c.session);
        neighbor.needs_end_of_lib = session.is_some_and(|s| s.ignores_unknown());
        neighbor.is_dirty = true;
    }

    /// Label Abort Request (RFC 5036 A.1.3)
    fn receive_abort(&mut self, n: u32, l: LabelMessage) {
        let Some((neighbor, db)) = self.neighbor_and_db(n) else { return };
        if l.request.is_some_and(|id| neighbor.labels.abort(db, id)) {
            let event = Event::from(Status::REQUEST_ABORTED);
            self.push(n, &Body::Notification(Notification { request: l.request, ..event.into() }));
        }
    }

    /// Advice of the neighbor. Unknown codes are ignored (RFC 5919 3).
    fn receive_notification(&mut self, now: Btime, n: u32, e: &Notification) {
        let status = e.event.status;
        let Some(neighbor) = self.neighbors.get_mut(n) else { return };
        let request = e.request.unwrap_or(e.event.message);
        if let Some(c) = neighbor.labels.answered(request) {
            return self.request_refused(now, n, c, status);
        }
        match status {
            Status::LABELS_AVAILABLE => {
                neighbor.has_no_labels = false;
                self.ask_again(n);
            }
            Status::END_OF_LIB if e.fec == Some(Fec::Family(Family::Ip4)) => self.labels_complete(n),
            Status::UNKNOWN_MESSAGE
            | Status::UNKNOWN_TLV
            | Status::UNKNOWN_FEC
            | Status::MISSING_PARAMETERS
            | Status::UNSUPPORTED_FAMILY
            | Status::UNSUPPORTED_CAPABILITY => {
                let router = neighbor.router;
                self.report(Report::Complaint { router, status });
            }
            _ => {}
        }
    }

    /// The neighbor has no label for us now (RFC 5036 A.1.9 to A.1.11).
    fn request_refused(&mut self, now: Btime, n: u32, c: u32, status: Status) {
        let Some(neighbor) = self.neighbors.get_mut(n) else { return };
        if status == Status::NO_LABELS {
            neighbor.has_no_labels = true;
            neighbor.labels.deferred.set(c);
        } else {
            self.ask_later(now, n, c);
        }
    }
    fn ask_later(&mut self, now: Btime, n: u32, c: u32) {
        if let Some(neighbor) = self.neighbors.get_mut(n) {
            neighbor.labels.deferred.set(c);
            neighbor.retry_at.get_or_insert(now + neighbor.retry_delay);
        }
    }
    /// Look at all classes with a deferred request, whether it is still needed.
    pub(super) fn ask_again(&mut self, n: u32) {
        let Some((neighbor, db)) = self.neighbor_and_db(n) else { return };
        if !neighbor.has_no_labels {
            neighbor.labels.deferred.iter().for_each(|c| db.mark(c));
            neighbor.labels.deferred.reset();
        }
    }
}

fn is_ip4(fec: &Fec) -> bool {
    match fec {
        Fec::All => true,
        Fec::Family(f) => *f == Family::Ip4,
        Fec::Nets(nets) => nets.iter().all(|n| n.prefix().is_ip4()),
    }
}
