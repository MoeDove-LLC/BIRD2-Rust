//! Classes: prefixes with their SIDs and routes, and what was made of them.
//!
//! A class has a number, by which everything else refers to it. It exists while there is a route or a SID for
//! it. The next hops of all routes are in one list ([`Gateways`]), and each of them knows its router.

use crate::conflicts::{Claims, PrefixFec};
use crate::options::{NextHop, Route};
use crate::sids::Candidate;
use bird_core::lib::ip::MPLS_NULL;
use bird_core::linkstate::{LabelBlocks, LsNode};
use bird_core::paths::{GatewayHop, Gateways, KeyIndex, Keyed, Slab, WorkList};
use smallvec::SmallVec;
use std::rc::Rc;

#[derive(PartialEq, Eq)]
pub enum ClassRoute {
    None,
    Local,
    Via { hops: Box<[GatewayHop]>, metric: u32, origin: Option<u32> },
}

/// Next hop with the label which packets get there, [`MPLS_NULL`] for none.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Out {
    pub hop: GatewayHop,
    pub label: u32,
    /// The label is that of LDP, so it is only for the MPLS table.
    pub is_ldp: bool,
}

/// What the outside was told to do with packets.
#[derive(PartialEq, Eq, Default)]
pub enum Sent {
    #[default]
    Nothing,
    Local,
    Forward(Box<[Out]>),
}
impl Sent {
    /// Next hops for packets which come without a label.
    pub fn path(&self) -> impl Iterator<Item = &Out> {
        let all = if let Sent::Forward(list) = self { &list[..] } else { &[] };
        all.iter().filter(|o| !o.is_ldp)
    }
    /// Is it the same for packets with our label? Who has given the label does not matter to them.
    pub fn has_same_entry(&self, o: &Sent) -> bool {
        match (self, o) {
            (Sent::Forward(a), Sent::Forward(b)) => {
                let of = |o: &Out| (o.hop, o.label);
                a.iter().map(of).eq(b.iter().map(of))
            }
            _ => self == o,
        }
    }
}

/// The path as the outside has it, apart from the next hops.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SentPath {
    pub metric: u32,
    pub label: Option<u32>,
}

/// What is wrong with the SIDs of a class.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Problem {
    /// Routers announce different ones.
    Contradiction,
    /// Another prefix has the index.
    Taken,
    OutsideBlock,
}

pub struct Class {
    pub fec: PrefixFec,
    pub route: ClassRoute,
    /// In the order of [`Candidate::place`], so the first one is used.
    pub candidates: SmallVec<[Candidate; 1]>,
    /// It gets the label of its index: no other class goes before it.
    pub is_owner: bool,
    pub sent: Sent,
    /// Labels with an entry, as [`crate::blocks::OwnBlocks::labels`] gives them.
    pub labels: [Option<u32>; 2],
    pub path: Option<SentPath>,
    pub problem: Option<Problem>,
    /// The outside has to hear everything again.
    pub is_repeated: bool,
}
impl Keyed for Class {
    type Key = PrefixFec;
    fn key(&self) -> &PrefixFec {
        &self.fec
    }
}
impl Class {
    fn new(fec: PrefixFec) -> Class {
        Class {
            fec,
            route: ClassRoute::None,
            candidates: SmallVec::new(),
            is_owner: false,
            sent: Sent::Nothing,
            labels: [None; 2],
            path: None,
            problem: None,
            is_repeated: false,
        }
    }
    /// The index which stands for the prefix, if no other prefix has it.
    pub fn index(&self) -> Option<u32> {
        self.candidates.first().map(|c| c.index)
    }
    /// Does the network belong to this router? Only for SIDs of mapping servers does that matter.
    pub fn belongs_to(&self, router: u32) -> bool {
        matches!(self.route, ClassRoute::Via { origin: Some(id), .. } if id == router)
    }
    fn is_unused(&self) -> bool {
        self.candidates.is_empty() && self.route == ClassRoute::None && self.sent == Sent::Nothing
    }
}

/// What matters of a router on one of our links.
#[derive(PartialEq, Debug)]
pub struct Neighbor {
    pub id: u32,
    /// Labels for shortest paths. Without algorithms it does no segment routing (RFC 8665 3.1).
    pub labels: LabelBlocks,
}
impl Neighbor {
    pub fn new(id: u32, record: Option<&LsNode>) -> Neighbor {
        let sr = record.filter(|r| r.reachable).and_then(|r| r.sr.as_ref());
        let sr = sr.filter(|sr| sr.algorithms.contains(&0));
        Neighbor { id, labels: sr.map_or_else(LabelBlocks::default, |sr| sr.global.clone()) }
    }
}

#[derive(Default)]
pub struct Database {
    classes: Slab<Class>,
    index: KeyIndex,
    pub claims: Claims,
    /// Classes to be looked at
    queue: WorkList,
    /// Each knows the router behind it, `None` when that is no neighbor in the IGP. Those without a route stay until all
    /// classes were looked at, as old entries, with which new ones are compared, may still refer to them.
    pub gateways: Gateways<Option<Rc<Neighbor>>>,
}

impl Database {
    pub fn get(&self, c: u32) -> Option<&Class> {
        self.classes.get(c)
    }
    pub fn get_mut(&mut self, c: u32) -> Option<&mut Class> {
        self.classes.get_mut(c)
    }
    pub fn iter(&self) -> impl Iterator<Item = (u32, &Class)> {
        self.classes.iter()
    }
    pub fn find(&self, fec: &PrefixFec) -> Option<u32> {
        self.index.find(&self.classes, fec)
    }
    pub fn find_class(&self, fec: &PrefixFec) -> Option<&Class> {
        self.get(self.find(fec)?)
    }
    /// The class of the prefix, which is created when there is none.
    fn create(&mut self, fec: PrefixFec) -> u32 {
        self.find(&fec).unwrap_or_else(|| self.index.add(&mut self.classes, Class::new(fec)))
    }
    pub fn drop_if_unused(&mut self, c: u32) {
        if self.get(c).is_some_and(Class::is_unused) {
            self.index.remove(&mut self.classes, c);
        }
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.classes.is_empty() && self.gateways.is_empty()
    }

    /// The class has to be looked at, see [`Self::next_changed`].
    pub fn mark(&mut self, c: u32) {
        self.queue.add(c);
    }
    pub fn mark_all(&mut self) {
        (0..self.classes.end()).for_each(|c| self.queue.add(c));
    }
    /// Tell the outside once more about everything it knows.
    pub fn repeat(&mut self) {
        self.classes.values_mut().for_each(|class| class.is_repeated = true);
        self.mark_all();
    }
    pub fn count(&self) -> usize {
        self.classes.len()
    }
    pub fn next_changed(&mut self) -> Option<u32> {
        self.queue.take_next()
    }
}

// SIDs

impl Database {
    /// Bring the candidates of one router up to date. Both lists have the order of [`crate::sids::candidates`].
    pub fn replace_candidates(&mut self, old: &[(PrefixFec, Candidate)], new: &[(PrefixFec, Candidate)]) {
        let name = |c: &(PrefixFec, Candidate)| (c.0, c.1.place());
        let mut new = new.iter().peekable();
        for o in old {
            while let Some(n) = new.next_if(|n| name(n) < name(o)) {
                self.set_candidate(n.0, n.1.place(), Some(n.1));
            }
            match new.next_if(|n| name(n) == name(o)) {
                Some(n) if n == o => {}
                n => self.set_candidate(o.0, o.1.place(), n.map(|n| n.1)),
            }
        }
        new.for_each(|n| self.set_candidate(n.0, n.1.place(), Some(n.1)));
    }
    fn set_candidate(&mut self, fec: PrefixFec, place: (u8, u32), new: Option<Candidate>) {
        let c = self.create(fec);
        let Some(class) = self.get_mut(c) else { return };
        let index = class.index();
        match (class.candidates.binary_search_by_key(&place, Candidate::place), new) {
            (Ok(i), Some(new)) => class.candidates[i] = new,
            (Ok(i), None) => drop(class.candidates.remove(i)),
            (Err(i), Some(new)) => class.candidates.insert(i, new),
            (Err(_), None) => {}
        }
        let new_index = class.index();
        if index != new_index {
            index.into_iter().for_each(|i| self.give_up(i, fec, c));
            new_index.into_iter().for_each(|i| self.claim(i, fec, c));
        }
        self.mark(c);
    }
    fn claim(&mut self, index: u32, fec: PrefixFec, c: u32) {
        let before = self.claims.owner(index);
        self.claims.insert(index, fec, c);
        if self.claims.owner(index) == Some(c) {
            before.into_iter().for_each(|b| self.set_owner(b, false));
            self.set_owner(c, true);
        }
    }
    fn give_up(&mut self, index: u32, fec: PrefixFec, c: u32) {
        self.claims.remove(index, fec, c);
        if self.get(c).is_some_and(|class| class.is_owner) {
            self.set_owner(c, false);
            self.claims.owner(index).into_iter().for_each(|next| self.set_owner(next, true));
        }
    }
    fn set_owner(&mut self, c: u32, is_owner: bool) {
        if let Some(class) = self.get_mut(c) {
            class.is_owner = is_owner;
            self.mark(c);
        }
    }
}

// Routes

impl Database {
    /// Returns whether the network has become ours or is not any more.
    pub fn set_route(&mut self, fec: PrefixFec, route: Option<&Route>) -> bool {
        let route = route.filter(|r| !matches!(r, Route::Via { hops, .. } if hops.is_empty()));
        if route.is_none() && self.find(&fec).is_none() {
            return false;
        }
        let c = self.create(fec);
        let new = match route {
            None => ClassRoute::None,
            Some(Route::Local) => ClassRoute::Local,
            Some(Route::Via { hops, metric, origin }) => {
                let hops = hops.iter().map(|h| self.gateways.hop(h)).collect();
                ClassRoute::Via { hops, metric: *metric, origin: *origin }
            }
        };
        let Some(class) = self.get_mut(c) else { return false };
        let is_changed = class.route != new;
        let is_ours = (class.route == ClassRoute::Local) != (new == ClassRoute::Local);
        let old = std::mem::replace(&mut class.route, new);
        if is_changed {
            self.mark(c);
        }
        if let ClassRoute::Via { hops, .. } = old {
            hops.iter().for_each(|h| self.gateways.leave(h));
        }
        is_ours
    }
    /// Is the router behind any of the gateways?
    pub fn has_router(&self, id: u32) -> bool {
        self.gateways.iter().any(|g| g.way.as_ref().is_some_and(|r| r.id == id))
    }
    /// Find the routers behind new gateways, or behind all of them. Marks all classes whose gateways have changed.
    pub fn resolve(&mut self, all: bool, mut router: impl FnMut(NextHop) -> Option<Rc<Neighbor>>) {
        let Database { gateways, classes, queue, .. } = self;
        let changed = gateways.resolve(all, |address, iface| router(NextHop { iface, address }));
        let Some(changed) = changed else { return };
        let is_changed = |class: &Class| match &class.route {
            ClassRoute::Via { hops, .. } => hops.iter().any(|h| changed.test(h.gateway)),
            _ => false,
        };
        classes.iter().filter(|(_, class)| is_changed(class)).for_each(|(c, _)| queue.add(c));
    }
}

/// A label for a packet which gets one.
pub fn on_packet(label: u32) -> Option<u32> {
    Some(label).filter(|l| *l != MPLS_NULL)
}
