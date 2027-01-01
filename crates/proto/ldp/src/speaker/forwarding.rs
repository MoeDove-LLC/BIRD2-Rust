//! From routes and labels of neighbors to entries, and to what we announce.

use super::*;
use crate::database::{Attributes, Class};
use crate::exchange::{Extra, Learned};
use crate::options::{Entry, Hop};
use std::rc::Rc;

/// Longest rest of a label for neighbors which restart. They could ask for weeks.
const MAX_REST: Btime = Btime::secs(600);

/// Next hops of a class by what is known about them.
#[derive(Default)]
struct Ways {
    /// With a label of the neighbor, and these labels.
    labelled: Vec<Hop>,
    learned: Vec<(u32, Learned)>,
    /// Routers without LDP.
    foreign: Vec<Hop>,
    /// There is a neighbor whose label is missing.
    is_blocked: bool,
}
impl Ways {
    /// Our labels end here: packets leave as they came to the network of labels.
    fn is_egress(&self) -> bool {
        self.labelled.is_empty() && !self.is_blocked
    }
    /// Next hops without a label are left out: they would get packets with labels which are meant
    /// for somebody behind them. Without any label, packets are dropped (RFC 3031 3.22) unless none of
    /// the next hops speaks LDP.
    fn entry(&self, class: &mut Class) -> Option<Action> {
        let label = class.label?;
        let entry = match &class.route {
            ClassRoute::None => None,
            ClassRoute::Local => Some(Entry::Local),
            ClassRoute::Via { .. } => {
                let hops = if self.is_egress() { &self.foreign } else { &self.labelled };
                (!hops.is_empty()).then(|| Entry::Forward(hops.clone()))
            }
        };
        if entry.is_none() && !class.has_entry {
            return None;
        }
        class.has_entry = entry.is_some();
        Some(Action::Entry { label, net: class.net.clone(), entry })
    }
    fn path(&self, class: &mut Class) -> Option<Action> {
        let net = &class.net;
        let is_host = net.pxlen() == net.prefix().max_pxlen();
        let has_path = is_host && !self.labelled.is_empty();
        if !has_path && !class.has_path {
            return None;
        }
        class.has_path = has_path;
        let metric = match class.route {
            ClassRoute::Via { metric, .. } => metric,
            _ => 0,
        };
        Some(Action::Path { net: net.clone(), metric, label: class.label, hops: self.labelled.clone() })
    }
}

impl Speaker {
    /// Find the neighbors of next hops: by their addresses (RFC 5036 2.7), and only on links
    /// where they send Hellos, as they do not switch labels on others (2.5.5).
    pub(super) fn resolve_gateways(&mut self) {
        let new = std::mem::take(&mut self.db.new_gateways);
        let Speaker { neighbors, discovery, db, .. } = self;
        let has_link = |n: u32, iface: u32| {
            let neighbor = neighbors.get(n);
            neighbor.is_some_and(|neighbor| neighbor.links.contains(&iface))
        };
        let way = |db: &Database, addr: IpAddr, iface: u32| {
            let owners = db.owners(addr);
            let says_hello = || discovery.at(Place::Link(iface)).any(|(_, a)| a.from == addr);
            match owners.iter().find(|n| has_link(**n, iface)) {
                Some(n) => Way::Open(*n),
                None if !owners.is_empty() || says_hello() => Way::Closed,
                None => Way::Foreign,
            }
        };
        if std::mem::take(&mut self.links_changed) {
            db.resolve(db.all_gateways(), way);
        } else if !new.is_empty() {
            db.resolve(new.into_iter(), way);
        }
    }

    /// Bring everything about a class up to date after any change.
    pub(super) fn update_class(&mut self, now: Btime, c: u32, new_label: &mut dyn FnMut() -> Option<u32>) {
        if self.db.get(c).is_some_and(|class| class.needs_label()) {
            self.give_label(now, c, new_label);
        }
        let ways = self.ways(c);
        self.update_entries(c, &ways);
        self.announce(c, &ways);
        self.request_labels(c);
        self.drop_if_unused(c);
    }

    fn ways(&self, c: u32) -> Ways {
        let mut ways = Ways::default();
        let Some(ClassRoute::Via { hops, .. }) = self.db.get(c).map(|class| &class.route) else {
            return ways;
        };
        for h in hops {
            let gateway = self.db.gateway(h);
            let to =
                RouteHop { gateway: gateway.addr, iface: gateway.iface, weight: h.weight, onlink: h.onlink };
            let neighbor = match gateway.way {
                Way::Foreign => {
                    ways.foreign.push(Hop { to, label: None });
                    continue;
                }
                Way::Closed => None,
                Way::Open(n) => {
                    self.neighbors.get(n).and_then(|neighbor| Some((n, neighbor.labels.learned(c)?)))
                }
            };
            match neighbor {
                Some((n, learned)) => {
                    let label = Some(learned.label()).filter(|l| *l != IMPLICIT_NULL);
                    ways.labelled.push(Hop { to, label });
                    ways.learned.push((n, learned));
                }
                None => ways.is_blocked = true,
            }
        }
        ways
    }

    fn update_entries(&mut self, c: u32, ways: &Ways) {
        let Some(class) = self.db.get_mut(c) else { return };
        if let Some(action) = ways.entry(class) {
            self.actions.push_back(action);
        }
        if let Some(action) = ways.path(class) {
            self.actions.push_back(action);
        }
    }

    /// A policy replay needs no new label or announcement to neighbors.
    pub(crate) fn replay_ids(&self, mpls: bool) -> Vec<u32> {
        self.db
            .iter()
            .filter(|(_, c)| if mpls { c.has_entry } else { c.has_path })
            .map(|(id, _)| id)
            .collect()
    }
    pub(crate) fn replay_key(&self, id: u32, mpls: bool) -> Option<NetAddr> {
        let class = self.db.get(id)?;
        Some(if mpls { NetAddr::Mpls { label: class.label? } } else { class.net.clone() })
    }
    pub(crate) fn replay_action(&mut self, id: u32, mpls: bool) -> Option<Action> {
        let ways = self.ways(id);
        let class = self.db.get_mut(id)?;
        if mpls {
            ways.entry(class)
        } else {
            ways.path(class)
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
        } else if ways.learned.is_empty() || known().any(|h| h.unwrap_or(0) == 0) {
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
            let Way::Open(n) = self.db.gateway(h).way else { continue };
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

    /// Neighbors which restart may use our labels for some time after their return (RFC 3478 3.3).
    pub(super) fn label_rest(&self) -> Btime {
        let time = |r: Restart| Btime::millis(i64::from(r.reconnect) + i64::from(r.recovery));
        let restarts = self.neighbors.iter().filter_map(|n| n.restart).map(time);
        restarts.max().unwrap_or(Btime::ZERO).min(MAX_REST)
    }

    /// A class needs a label.
    fn give_label(&mut self, now: Btime, c: u32, new_label: &mut dyn FnMut() -> Option<u32>) {
        let label = new_label();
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
    pub(super) fn retry_labels(&mut self, now: Btime, new_label: &mut dyn FnMut() -> Option<u32>) {
        let needs_label = |c: &u32| self.db.get(*c).is_some_and(|class| class.needs_label());
        let first = self.shortage.classes.iter().find(needs_label);
        match first {
            Some(c) => self.give_label(now, c, new_label),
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
