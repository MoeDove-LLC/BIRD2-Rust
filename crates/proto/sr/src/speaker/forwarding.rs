//! From SIDs and routes to entries and paths.

use super::*;
use crate::database::{on_packet, Class, Out, Problem, Sent, SentPath};
use bird_core::lib::ip::MPLS_NULL;
use bird_core::linkstate::SidFlags;
use bird_core::mpls::{EXPLICIT_NULL, EXPLICIT_NULL6};
use bird_core::paths::GatewayHop;

/// Label for a packet to a next hop, by RFC 8665 5 and RFC 8660 2.10.1.
pub(super) fn state_of(class: &Class, index: u32, router: Option<&Neighbor>) -> HopState {
    let Some(router) = router else { return HopState::NotNeighbor };
    let labelled = |label| HopState::Labelled { router: router.id, label };
    let place = class.candidates.binary_search_by_key(&(0, router.id), |c| c.place());
    match place.ok().map(|i| class.candidates[i].flags) {
        // The router has the prefix itself, whether the route ends there or passes through.
        Some(flags) if !flags.contains(SidFlags::NO_PHP) => return labelled(MPLS_NULL),
        Some(flags) if flags.contains(SidFlags::EXPLICIT_NULL) => {
            return labelled(if class.fec.is_ip6() { EXPLICIT_NULL6 } else { EXPLICIT_NULL });
        }
        Some(_) => {}
        // A mapping server does not know what the owner of the prefix wants.
        None if class.candidates.first().is_some_and(|c| c.is_mapped()) && class.belongs_to(router.id) => {
            return labelled(MPLS_NULL);
        }
        None => {}
    }
    match router.labels.label(index) {
        Some(label) => labelled(label),
        None if router.labels.is_empty() => HopState::NoSegments { router: router.id },
        None => HopState::SmallBlock { router: router.id },
    }
}

impl Speaker {
    /// The index of a class which may have entries, and what is wrong with it.
    fn index_of(&self, class: &Class) -> (Option<u32>, Option<Problem>) {
        match class.index() {
            // Others may have this algorithm, so its SIDs take part in the choice.
            Some(_) if class.fec.algorithm != 0 => (None, None),
            Some(_) if !class.is_owner => (None, Some(Problem::Taken)),
            // RFC 8402 3.1.2. After a change of the block, the entry stays for those who know the old one.
            Some(i) if self.options.global.label(i).is_none() => (Some(i), Some(Problem::OutsideBlock)),
            index => (index, None),
        }
    }

    /// Bring entries and the path of a class up to date after any change.
    pub(super) fn update_class(&mut self, c: u32, outside: &mut dyn Outside) {
        let Some(class) = self.db.get(c) else { return };
        let (index, problem) = self.index_of(class);
        let sent = index.map_or(Sent::Nothing, |i| self.ways(class, i, outside));
        let index = index.filter(|_| sent != Sent::Nothing);
        let labels = index.map_or([None; 2], |i| self.blocks.labels(i));
        self.note_problem(c, problem);
        self.replace(c, sent, labels);
        self.db.drop_if_unused(c);
    }

    /// What has to be done with packets for the class. Next hops without a label are left out, as they would
    /// get packets which are meant for somebody behind them. When none remains, packets are dropped.
    fn ways(&self, class: &Class, index: u32, outside: &mut dyn Outside) -> Sent {
        let hops = match &class.route {
            ClassRoute::None => return Sent::Nothing,
            ClassRoute::Local => return Sent::Local,
            ClassRoute::Via { hops, .. } => hops,
        };
        let mut out = |hop: &GatewayHop| {
            let state = state_of(class, index, self.db.gateways.get(hop).way.as_deref());
            if let HopState::Labelled { label, .. } = state {
                return Some(Out { hop: *hop, label, is_ldp: false });
            }
            let label = outside.ldp_label(&class.fec.net(), &self.db.gateways.route_hop(hop))?;
            Some(Out { hop: *hop, label, is_ldp: true })
        };
        let list: Box<[Out]> = hops.iter().filter_map(&mut out).collect();
        if list.is_empty() {
            Sent::Nothing
        } else {
            Sent::Forward(list)
        }
    }

    /// Tell the outside what is different. New entries come before the path, which announces our label.
    fn replace(&mut self, c: u32, sent: Sent, labels: [Option<u32>; 2]) {
        let Some(class) = self.db.get_mut(c) else { return };
        let old = std::mem::replace(&mut class.sent, sent);
        let old_labels = std::mem::replace(&mut class.labels, labels);
        let is_repeated = std::mem::take(&mut class.is_repeated);
        let is_same = !is_repeated && class.sent.has_same_entry(&old);
        let is_same_path = !is_repeated && class.sent.path().eq(old.path());
        for label in labels.into_iter().flatten().filter(|l| !is_same || !old_labels.contains(&Some(*l))) {
            self.take_label(label, c);
            let entry = self.db.get(c).and_then(|class| self.entry(&class.sent));
            self.actions.push_back(Action::Entry { label, entry });
        }
        self.update_path(c, is_same_path);
        for label in old_labels.into_iter().flatten().filter(|l| !labels.contains(&Some(*l))) {
            if self.owners.get(&label) == Some(&c) {
                self.owners.remove(&label);
                self.gone.push(label);
            }
        }
    }
    fn update_path(&mut self, c: u32, has_same_hops: bool) {
        let Some(class) = self.db.get_mut(c) else { return };
        let metric = match &class.route {
            ClassRoute::Via { metric, .. } => *metric,
            _ => 0,
        };
        let may_use = class.fec.is_host() && class.problem != Some(Problem::OutsideBlock);
        let has_path = may_use && class.sent.path().next().is_some();
        let path = has_path.then_some(SentPath { metric, label: class.labels[0] });
        if path == class.path && (has_same_hops || path.is_none()) {
            return;
        }
        class.path = path;
        self.send_path(c);
    }
    fn send_path(&mut self, c: u32) {
        let Some(class) = self.db.get(c) else { return };
        let SentPath { metric, label } = class.path.unwrap_or(SentPath { metric: 0, label: None });
        let hops = class.sent.path().filter(|_| class.path.is_some()).map(|o| self.hop(o)).collect();
        self.actions.push_back(Action::Path { net: class.fec.net(), metric, label, hops });
    }
    /// The class gets this label. Another one may have had it: somebody else announces its index now. When
    /// others were told that the label leads to that class, they have to hear before that this is over.
    fn take_label(&mut self, label: u32, c: u32) {
        let Some(old) = self.owners.insert(label, c).filter(|old| *old != c) else { return };
        let Some(class) = self.db.get_mut(old) else { return };
        let is_it = |l: &Option<u32>| *l == Some(label);
        class.labels.iter_mut().filter(|l| is_it(l)).for_each(|l| *l = None);
        if let Some(path) = class.path.as_mut().filter(|p| is_it(&p.label)) {
            path.label = None;
            self.send_path(old);
        }
    }

    fn entry(&self, sent: &Sent) -> Option<Entry> {
        match sent {
            Sent::Nothing => None,
            Sent::Local => Some(Entry::Local),
            Sent::Forward(list) => Some(Entry::Forward(list.iter().map(|o| self.hop(o)).collect())),
        }
    }
    fn hop(&self, o: &Out) -> Hop {
        Hop { to: self.db.gateways.route_hop(&o.hop), label: on_packet(o.label) }
    }

    /// Report classes which have a new problem, but only one of them with its details: there may be
    /// thousands after one mistake.
    fn note_problem(&mut self, c: u32, problem: Option<Problem>) {
        let Some(class) = self.db.get(c) else { return };
        let used = class.candidates.first().filter(|_| class.fec.algorithm == 0);
        let other = used.and_then(|used| class.candidates.iter().find(|c| c.contradicts(used)));
        // The SID with the problem. When the prefix has no label at all, that is more important.
        let (problem, candidate) = match problem {
            Some(_) => (problem, used),
            None => (other.map(|_| Problem::Contradiction), other),
        };
        if let Some(o) = candidate.filter(|_| problem != class.problem) {
            let (net, router) = (class.fec.net(), o.router);
            match &mut self.unused {
                Some(Report::Unused { others, .. }) => *others += 1,
                _ => {
                    let why = self.why_unused(class, o);
                    self.unused = why.map(|why| Report::Unused { net, router, why, others: 0 });
                }
            }
        }
        if let Some(class) = self.db.get_mut(c) {
            class.problem = problem;
        }
    }
}
