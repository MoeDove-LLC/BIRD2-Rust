//! From routes and labels of neighbors to entries, and to what we announce.

use super::*;
use crate::database::Attributes;
use crate::exchange::{Extra, Learned};
use crate::options::{Entry, Hop, Outside};
use std::rc::Rc;

/// Rest of a label whose neighbors may not have heard yet that a session has ended.
const MIN_REST: Btime = Btime::secs(5);
/// Longest rest for neighbors which restart. They could ask for weeks.
const MAX_REST: Btime = Btime::secs(600);

/// Next hops of a class by what is known about them.
#[derive(Default)]
struct Ways {
    /// With a label of the neighbor, and these labels.
    labelled: Vec<Hop>,
    learned: Vec<(u32, Learned)>,
    /// Without one, but with a label of another protocol, which leads to the same network (RFC 8661 3.1.1).
    others: Vec<Hop>,
    /// Routers without LDP.
    foreign: Vec<Hop>,
    /// There is a neighbor whose label is missing.
    is_blocked: bool,
}
impl Ways {
    /// Our labels end here: packets leave as they came to the network of labels.
    fn is_egress(&self) -> bool {
        self.labelled.is_empty() && self.others.is_empty() && !self.is_blocked
    }
}

impl Speaker {
    /// Find the neighbors of next hops: by their addresses (RFC 5036 2.7), and only on links
    /// where they send Hellos, as they do not switch labels on others (2.5.5).
    pub(super) fn resolve_gateways(&mut self) {
        let Speaker { neighbors, discovery, acquaintances, db, .. } = self;
        let has_link = |n: u32, iface: u32| {
            let neighbor = neighbors.get(n);
            neighbor.is_some_and(|neighbor| neighbor.links.contains(&iface))
        };
        let way = |owners: &[u32], addr: IpAddr, iface: u32| {
            let says_hello = || discovery.at(Place::Link(iface)).any(|(_, a)| a.from == addr);
            let way = match owners.iter().find(|n| has_link(**n, iface)) {
                Some(n) => Way::Open(*n),
                None if !owners.is_empty() || says_hello() => Way::Closed,
                None if acquaintances.is_silent(iface, addr) => Way::Foreign,
                None if discovery.is_unsure(Place::Link(iface)) => Way::Unknown,
                None => Way::Foreign,
            };
            if way != Way::Unknown && discovery.is_usable(Place::Link(iface)) {
                acquaintances.note(iface, addr, way != Way::Foreign);
            }
            way
        };
        db.resolve(std::mem::take(&mut self.links_changed), way);
    }

    /// Bring everything about a class up to date after any change.
    pub(super) fn update_class(&mut self, now: Btime, c: u32, outside: &mut dyn Outside) {
        if self.db.get(c).is_some_and(|class| class.needs_label()) {
            self.give_label(now, c, outside);
        }
        let ways = self.ways(c, outside);
        self.update_entries(c, &ways);
        self.announce(c, &ways);
        self.request_labels(c);
        self.drop_if_unused(c);
    }

    fn ways(&self, c: u32, outside: &mut dyn Outside) -> Ways {
        let mut ways = Ways::default();
        let Some(class) = self.db.get(c) else { return ways };
        let ClassRoute::Via { hops, .. } = &class.route else { return ways };
        let on_packet = |label| Some(label).filter(|l| *l != IMPLICIT_NULL);
        for h in hops {
            let (to, way) = (self.db.gateways.route_hop(h), self.db.gateways.get(h).way);
            let neighbor = match way {
                Way::Open(n) => self.neighbors.get(n).and_then(|x| Some((n, x.labels.learned(c)?))),
                Way::Foreign | Way::Unknown | Way::Closed => None,
            };
            if let Some((n, learned)) = neighbor {
                ways.labelled.push(Hop { to, label: on_packet(learned.label()) });
                ways.learned.push((n, learned));
            } else if let Some(label) = outside.other_label(&class.net, &to) {
                ways.others.push(Hop { to, label: on_packet(label) });
            } else if way == Way::Foreign {
                ways.foreign.push(Hop { to, label: None });
            } else {
                ways.is_blocked = true;
            }
        }
        ways
    }

    /// Next hops without a label are left out: they would get packets with labels which are meant
    /// for somebody behind them. Without any label, packets are dropped (RFC 3031 3.22) unless none of
    /// the next hops speaks LDP.
    fn update_entries(&mut self, c: u32, ways: &Ways) {
        let Some(class) = self.db.get_mut(c) else { return };
        let net = class.net.clone();
        let is_host = net.pxlen() == net.prefix().max_pxlen();
        let (entry, metric) = match &class.route {
            ClassRoute::None => (None, 0),
            ClassRoute::Local => (Some(Entry::Local), 0),
            ClassRoute::Via { metric, .. } => {
                let hops = match ways.is_egress() {
                    true => ways.foreign.clone(),
                    false => ways.labelled.iter().chain(&ways.others).copied().collect(),
                };
                ((!hops.is_empty()).then_some(Entry::Forward(hops)), *metric)
            }
        };
        if let Some(label) = class.label {
            if entry.is_some() || class.has_entry {
                class.has_entry = entry.is_some();
                self.actions.push_back(Action::Entry { label, net: net.clone(), entry });
            }
        }
        let has_path = is_host && !ways.labelled.is_empty();
        if has_path || class.has_path {
            class.has_path = has_path;
            let hops = if has_path { ways.labelled.clone() } else { vec![] };
            self.actions.push_back(Action::Path { net, metric, label: class.label, hops });
        }
    }

    pub(super) fn null_label(&self) -> u32 {
        if self.options.explicit_null {
            EXPLICIT_NULL
        } else {
            IMPLICIT_NULL
        }
    }
    /// Tell neighbors when the label or its attributes are new (RFC 5036 3.5.7.1.1).
    fn announce(&mut self, c: u32, ways: &Ways) {
        let null = self.null_label();
        let attributes = self.attributes(c, ways);
        let Some(class) = self.db.get_mut(c) else { return };
        let label = match class.route {
            ClassRoute::None => None,
            ClassRoute::Local => class.label.or(Some(null)),
            ClassRoute::Via { .. } => class.label,
        };
        if label == class.announced && attributes == class.attributes {
            return;
        }
        class.announced = label;
        class.attributes = attributes;
        for neighbor in self.neighbors.iter_mut().filter(|n| n.is_up) {
            neighbor.labels.pending.set(c);
            neighbor.is_dirty = true;
            if label.is_none() {
                // When the class comes back, it is a new one for everybody.
                neighbor.labels.released.clear(c);
            }
        }
    }

    /// Prepare_Label_Mapping_Attributes (RFC 5036 A.2.8). Several next hops are not
    /// foreseen there: the one which is farthest away counts, and a TLV which we do not know is
    /// passed on when all of them have it.
    fn attributes(&self, c: u32, ways: &Ways) -> Attributes {
        let detects_loops = self.options.path_limit.is_some();
        let is_egress = match self.db.get(c).map(|class| &class.route) {
            None | Some(ClassRoute::None) => return Attributes::default(),
            Some(ClassRoute::Local) => true,
            Some(ClassRoute::Via { .. }) => ways.is_egress(),
        };
        if is_egress {
            return Attributes { hops: detects_loops.then_some(1), extra: None };
        }
        let known = || ways.learned.iter().map(|(_, l)| l.hops());
        let hops = if !detects_loops && known().all(|h| h.is_none()) {
            None
        } else if ways.learned.is_empty() || !ways.others.is_empty() || known().any(|h| h.unwrap_or(0) == 0) {
            Some(0)
        } else {
            known().flatten().max().map(|h| h.saturating_add(1))
        };
        let extras: Vec<Option<&Rc<Extra>>> =
            ways.learned.iter().map(|(n, _)| self.neighbors.get(*n)?.labels.extra(c)).collect();
        let path = if detects_loops {
            let paths = extras.iter().flatten().map(|e| &e.path[..]);
            let longest = paths.max_by_key(|p| p.len()).unwrap_or(&[]);
            [&[self.options.router_id], longest].concat()
        } else {
            vec![]
        };
        let unknown = extras.first().and_then(|e| Some(&e.as_ref()?.unknown));
        let have_all = |u: &&Vec<u8>| extras.iter().all(|e| e.is_some_and(|e| e.unknown == **u));
        let extra = Extra { path, unknown: unknown.filter(have_all).cloned().unwrap_or_default() };
        Attributes { hops, extra: (extra != Extra::default()).then(|| Rc::new(extra)) }
    }

    /// A neighbor announces its labels by itself, except for those which we have given back.
    fn request_labels(&mut self, c: u32) {
        let Some(class) = self.db.get_mut(c) else { return };
        let is_moved = std::mem::take(&mut class.is_moved);
        let Some(ClassRoute::Via { hops, .. }) = self.db.get(c).map(|class| &class.route) else { return };
        for h in hops {
            let Way::Open(n) = self.db.gateways.get(h).way else { continue };
            let neighbor = self.neighbors.get_mut(n);
            let Some(neighbor) = neighbor.filter(|n| n.is_up && n.labels.learned(c).is_none()) else {
                continue;
            };
            let labels = &mut neighbor.labels;
            if is_moved {
                labels.deferred.clear(c);
            }
            if labels.is_asked(c) || !labels.refused.test(c) && !neighbor.has_refused_more {
                continue;
            }
            if neighbor.has_no_labels {
                labels.deferred.set(c);
            } else {
                labels.asking.set(c);
                neighbor.is_dirty = true;
            }
        }
    }

    /// Give back the label of a class without a route, and forget the class when nobody has a label for
    /// it.
    fn drop_if_unused(&mut self, c: u32) {
        let Some(class) = self.db.get(c).filter(|class| class.is_label_free()) else { return };
        let (label, is_used) = (class.label, class.users > 0);
        self.db.set_label(c, None);
        if let Some(label) = label {
            let rest = self.label_rest();
            self.actions.push_back(Action::FreeLabel { label, rest });
        }
        if !is_used {
            self.neighbors.iter_mut().for_each(|n| n.labels.drop_class(c));
            self.db.remove(c);
        }
    }

    /// Neighbors may use our labels for a moment after the end of a session of which they have not heard yet, and those
    /// which restart for some time after their return (RFC 3478 3.3).
    pub(super) fn label_rest(&self) -> Btime {
        let time = |r: Restart| Btime::millis(i64::from(r.reconnect) + i64::from(r.recovery));
        let restarts = self.neighbors.iter().filter_map(|n| n.restart).map(time);
        restarts.max().unwrap_or(Btime::ZERO).clamp(MIN_REST, MAX_REST)
    }

    /// A class needs a label.
    fn give_label(&mut self, now: Btime, c: u32, outside: &mut dyn Outside) {
        let label = outside.new_label();
        self.db.set_label(c, label);
        if label.is_some() {
            if self.shortage.retry.is_some() {
                self.end_shortage();
            }
            return;
        }
        self.shortage.classes.set(c);
        if self.shortage.retry.is_none() {
            self.shortage.retry = Some(now + SHORTAGE_RETRY);
            self.report(Report::NoLabels);
        }
    }
    /// One class tries to get a label. When there is one, others follow.
    pub(super) fn retry_labels(&mut self, now: Btime, outside: &mut dyn Outside) {
        let needs_label = |c: &u32| self.db.get(*c).is_some_and(|class| class.needs_label());
        let first = self.shortage.classes.iter().find(needs_label);
        match first {
            Some(c) => self.give_label(now, c, outside),
            None => self.end_shortage(),
        }
    }
    fn end_shortage(&mut self) {
        let Shortage { classes, .. } = std::mem::take(&mut self.shortage);
        classes.iter().for_each(|c| self.db.mark(c));
        for n in self.neighbors.numbers() {
            if self.neighbors.get_mut(n).is_some_and(|n| std::mem::take(&mut n.knows_shortage)) {
                self.notify(n, Status::LABELS_AVAILABLE.into());
            }
        }
    }
}
