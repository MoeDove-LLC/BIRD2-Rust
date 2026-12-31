//! Messages are made when they can be sent, from the state at that time.

use super::*;

/// Octets for one call of [`Speaker::transmit`], and classes which are looked for at once.
const CHUNK: usize = 1 << 16;
const BATCH: usize = 1024;

impl Speaker {
    /// Tell the outside about connections with something to send.
    pub(super) fn wake_writers(&mut self) {
        for (id, c) in &mut self.conns {
            let neighbor = c.neighbor.and_then(|n| self.neighbors.get(n));
            let has_work = neighbor.is_some_and(|n| n.is_up && n.is_dirty);
            if !c.is_writing && (has_work || c.session.waiting() > 0) {
                c.is_writing = true;
                self.actions.push_back(Action::Write { conn: *id });
            }
        }
    }

    /// The next PDUs for a connection. Nothing means that everything was sent, and
    /// [`Action::Write`] will tell when there is more. All actions have to be taken before.
    pub fn transmit(&mut self, now: Btime, conn: ConnId) -> Vec<u8> {
        self.make_messages(conn);
        let is_congested = self.is_congested(conn);
        let Some(c) = self.conns.get_mut(&conn) else { return vec![] };
        let data = c.session.take(now);
        c.is_writing = !data.is_empty();
        if c.is_paused && !is_congested {
            c.is_paused = false;
            self.actions.push_back(Action::Read { conn, on: true });
        }
        data
    }

    /// Send something to a neighbor whose session is up, at least a KeepAlive. When it does not know the session any
    /// more, there is no answer.
    pub fn probe(&mut self, router: u32) {
        let neighbor = self.neighbors.find(router).and_then(|n| self.neighbors.get(n)).filter(|n| n.is_up);
        if let Some(c) = neighbor.and_then(|n| self.conns.get_mut(&n.conn?)) {
            c.session.probe();
        }
    }

    fn make_messages(&mut self, id: ConnId) {
        let null = self.null_label();
        let Speaker { conns, neighbors, db, addresses, .. } = self;
        let Some(c) = conns.get_mut(&id) else { return };
        let neighbor = c.neighbor.and_then(|n| neighbors.get_mut(n));
        let Some(neighbor) = neighbor.filter(|n| n.is_up && n.is_dirty) else { return };
        let mut out = Output { session: &mut c.session, db, neighbor, null };
        // Without our addresses, the neighbor could not use our labels.
        out.addresses(addresses);
        out.neighbor.is_dirty = out.labels();
    }
}

/// Everything needed for messages to one neighbor.
struct Output<'a> {
    session: &'a mut Session,
    db: &'a mut Database,
    neighbor: &'a mut Neighbor,
    /// Label for our own networks.
    null: u32,
}

impl Output<'_> {
    /// Address messages for the difference between what is and what the neighbor knows.
    fn addresses(&mut self, ours: &[IpAddr]) {
        if self.neighbor.told_addresses == ours {
            return;
        }
        let told = std::mem::replace(&mut self.neighbor.told_addresses, ours.to_vec());
        let missing_in = |a: &[IpAddr], b: &[IpAddr]| -> Vec<IpAddr> {
            a.iter().filter(|x| b.binary_search(x).is_err()).copied().collect()
        };
        let family = Family::Ip4;
        for (withdraw, list) in [(true, missing_in(&told, ours)), (false, missing_in(ours, &told))] {
            for part in list.chunks(self.session.max_addresses(family)) {
                self.session.push(&Body::Address(AddressMessage {
                    withdraw,
                    family,
                    addresses: part.to_vec(),
                }));
            }
        }
    }

    /// All messages about labels, or a part of them. `true` when there may be more.
    fn labels(&mut self) -> bool {
        if let AllLabels::Wanted(request) = self.neighbor.all_labels {
            self.mark_all();
            self.neighbor.all_labels = AllLabels::Pending(request);
        }
        let has_early_request = self.answer_requests();
        self.ask();
        loop {
            // Entries of classes which are still marked were not given to the outside.
            let pending = self.neighbor.labels.pending.iter().filter(|c| !self.db.is_marked(*c));
            let batch: Vec<u32> = pending.take(BATCH).collect();
            if batch.is_empty() {
                break;
            }
            for c in batch {
                if self.session.waiting() >= CHUNK {
                    return true;
                }
                self.neighbor.labels.pending.clear(c);
                self.send_class(c);
            }
        }
        if has_early_request || self.neighbor.labels.pending.iter().next().is_some() {
            return true;
        }
        let last = std::mem::replace(&mut self.neighbor.all_labels, AllLabels::Sent);
        if matches!(last, AllLabels::Pending(_)) && self.session.ignores_unknown() {
            // RFC 5919 4
            let end = Notification::from(Event::from(Status::END_OF_LIB));
            let fec = Some(Fec::Family(Family::Ip4));
            self.session.push(&Body::Notification(Notification { fec, ..end }));
        }
        false
    }

    /// The neighbor gets everything, also what it has already or has given back.
    fn mark_all(&mut self) {
        let labels = &mut self.neighbor.labels;
        labels.released.reset();
        for (c, _) in self.db.iter().filter(|(_, class)| class.announced.is_some()) {
            labels.pending.set(c);
        }
    }

    /// Announce the label of a class, or withdraw it.
    fn send_class(&mut self, c: u32) {
        let labels = &mut self.neighbor.labels;
        // A new label could be taken for the old one before the withdrawal is answered.
        if labels.waits.test(c) {
            return;
        }
        let Some(class) = self.db.get(c) else { return };
        if class.announced.is_some() {
            if !labels.released.test(c) {
                let request = match self.neighbor.all_labels {
                    AllLabels::Pending(request) => request,
                    _ => None,
                };
                self.send_mapping(c, request);
            }
        } else if labels.holds.test(c) {
            let label = if labels.is_null.test(c) { Some(self.null) } else { class.label };
            let m = LabelMessage::new(LabelKind::Withdraw, class.net.clone().into(), label);
            self.session.push(&Body::Label(m));
            labels.withdrawn(c);
        }
    }
    fn send_mapping(&mut self, c: u32, request: Option<u32>) {
        let Some(class) = self.db.get(c) else { return };
        let mut m = LabelMessage::new(LabelKind::Mapping, class.net.clone().into(), class.announced);
        m.request = request;
        m.hops = class.attributes.hops;
        if let Some(extra) = &class.attributes.extra {
            m.path = (!extra.path.is_empty()).then(|| extra.path.clone());
            m.unknown.clone_from(&extra.unknown);
        }
        let is_null = class.announced != class.label;
        let id = self.session.push(&Body::Label(m));
        self.neighbor.labels.sent(self.db, c, is_null, id);
    }

    /// `true` when a request is about a class whose entry was not given to the outside yet.
    fn answer_requests(&mut self) -> bool {
        let mut is_any_early = false;
        for (id, c) in self.neighbor.labels.take_requests() {
            let labels = &mut self.neighbor.labels;
            let is_early = self.db.is_marked(c);
            // The release of the old label will continue with the first kind.
            if labels.waits.test(c) || is_early {
                labels.keep_request(c, id);
                is_any_early |= is_early;
                continue;
            }
            let Some(class) = self.db.get(c) else { continue };
            if class.announced.is_some() {
                labels.pending.clear(c);
                self.send_mapping(c, Some(id));
            } else {
                let status = match class.route {
                    ClassRoute::None => Status::NO_ROUTE,
                    _ => Status::NO_LABELS,
                };
                self.neighbor.knows_shortage |= status == Status::NO_LABELS;
                self.session.notify(Event { status, message: id, kind: LabelKind::Request.number() }, None);
            }
            self.db.unhold(c);
        }
        is_any_early
    }

    /// Request labels which we have given back and need now.
    fn ask(&mut self) {
        for c in std::mem::take(&mut self.neighbor.labels.asking).iter() {
            if let Some(class) = self.db.get(c) {
                let mut m = LabelMessage::new(LabelKind::Request, class.net.clone().into(), None);
                // Everything is merged here, so each request is one of an ingress (RFC 5036 A.2.7).
                m.hops = class.attributes.hops.map(|_| 1);
                let id = self.session.push(&Body::Label(m));
                self.neighbor.labels.ask(c, id);
            }
        }
    }
}
