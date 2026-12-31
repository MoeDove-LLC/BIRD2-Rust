//! Classes: prefixes with their SIDs and routes, and what was made of them.
//!
//! A class has a number, by which everything else refers to it. It exists while there is a route or a SID for
//! it. The next hops of all routes are in one list, as many routes have the same. Each of them knows its
//! router, so a route finds the labels without any search.

use crate::conflicts::{Claims, PrefixFec};
use crate::options::{NextHop, Route, RouteHop};
use crate::sids::Candidate;
use bird_core::lib::bits::Bmap;
use bird_core::lib::ip::MPLS_NULL;
use bird_core::linkstate::{LabelBlocks, LsNode};
use hashbrown::{DefaultHashBuilder, HashMap, HashTable};
use smallvec::SmallVec;
use std::collections::VecDeque;
use std::hash::BuildHasher;
use std::rc::Rc;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ClassHop {
    /// Number in the list of gateways
    pub gateway: u32,
    pub weight: u8,
    pub onlink: bool,
}

#[derive(PartialEq, Eq)]
pub enum ClassRoute {
    None,
    Local,
    Via { hops: Box<[ClassHop]>, metric: u32, origin: Option<u32> },
}

/// Next hop with the label which packets get there, [`MPLS_NULL`] for none.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Out {
    pub hop: ClassHop,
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

pub struct Gateway {
    pub at: NextHop,
    /// `None` when it is no neighbor in the IGP.
    pub router: Option<Rc<Neighbor>>,
    users: u32,
}

#[derive(Default)]
pub struct Database {
    classes: Vec<Option<Class>>,
    free: Vec<u32>,
    index: HashTable<u32>,
    hasher: DefaultHashBuilder,
    pub claims: Claims,
    /// Classes to be looked at, in order and as a set.
    queue: VecDeque<u32>,
    is_queued: Bmap,
    gateways: Vec<Gateway>,
    free_gateways: Vec<u32>,
    gateway_index: HashMap<NextHop, u32>,
    /// Gateways without a route. Old entries, with which new ones are compared, may still refer to them.
    unused_gateways: Vec<u32>,
    /// Gateways whose routers are not known yet
    pub new_gateways: Vec<u32>,
}

impl Database {
    pub fn get(&self, c: u32) -> Option<&Class> {
        self.classes.get(c as usize)?.as_ref()
    }
    pub fn get_mut(&mut self, c: u32) -> Option<&mut Class> {
        self.classes.get_mut(c as usize)?.as_mut()
    }
    pub fn iter(&self) -> impl Iterator<Item = (u32, &Class)> {
        self.classes.iter().enumerate().filter_map(|(c, class)| Some((c as u32, class.as_ref()?)))
    }
    pub fn find(&self, fec: &PrefixFec) -> Option<u32> {
        let is_it = |c: &u32| self.get(*c).is_some_and(|class| class.fec == *fec);
        self.index.find(self.hasher.hash_one(fec), is_it).copied()
    }
    pub fn find_class(&self, fec: &PrefixFec) -> Option<&Class> {
        self.get(self.find(fec)?)
    }
    /// The class of the prefix, which is created when there is none.
    fn create(&mut self, fec: PrefixFec) -> u32 {
        if let Some(c) = self.find(&fec) {
            return c;
        }
        let c = self.free.pop().unwrap_or(self.classes.len() as u32);
        match self.classes.get_mut(c as usize) {
            Some(place) => *place = Some(Class::new(fec)),
            None => self.classes.push(Some(Class::new(fec))),
        }
        let Database { index, hasher, classes, .. } = self;
        let hash_of = |c: &u32| {
            let class = classes.get(*c as usize).and_then(|class| class.as_ref());
            class.map_or(0, |class| hasher.hash_one(class.fec))
        };
        index.insert_unique(hasher.hash_one(fec), c, hash_of);
        c
    }
    pub fn drop_if_unused(&mut self, c: u32) {
        let Some(fec) = self.get(c).filter(|class| class.is_unused()).map(|class| class.fec) else { return };
        self.classes[c as usize] = None;
        if let Ok(entry) = self.index.find_entry(self.hasher.hash_one(fec), |other| *other == c) {
            entry.remove();
        }
        self.free.push(c);
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.count() == 0 && self.index.is_empty() && self.gateways.len() == self.free_gateways.len()
    }

    /// The class has to be looked at, see [`Self::next_changed`].
    pub fn mark(&mut self, c: u32) {
        if !self.is_queued.test(c) {
            self.is_queued.set(c);
            self.queue.push_back(c);
        }
    }
    pub fn mark_all(&mut self) {
        (0..self.classes.len() as u32).for_each(|c| self.mark(c));
    }
    /// Tell the outside once more about everything it knows.
    pub fn repeat(&mut self) {
        self.classes.iter_mut().flatten().for_each(|class| class.is_repeated = true);
        self.mark_all();
    }
    pub fn count(&self) -> usize {
        self.classes.len() - self.free.len()
    }
    pub fn next_changed(&mut self) -> Option<u32> {
        let c = self.queue.pop_front()?;
        self.is_queued.clear(c);
        Some(c)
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
                let hops = hops.iter().map(|h| ClassHop {
                    gateway: self.use_gateway(NextHop { iface: h.iface, address: h.gateway }),
                    weight: h.weight,
                    onlink: h.onlink,
                });
                ClassRoute::Via { hops: hops.collect(), metric: *metric, origin: *origin }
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
            hops.iter().for_each(|h| self.unuse_gateway(h.gateway));
        }
        is_ours
    }
    fn use_gateway(&mut self, at: NextHop) -> u32 {
        if let Some(g) = self.gateway_index.get(&at) {
            self.gateways[*g as usize].users += 1;
            return *g;
        }
        let gateway = Gateway { at, router: None, users: 1 };
        let g = self.free_gateways.pop().unwrap_or(self.gateways.len() as u32);
        match self.gateways.get_mut(g as usize) {
            Some(place) => *place = gateway,
            None => self.gateways.push(gateway),
        }
        self.gateway_index.insert(at, g);
        self.new_gateways.push(g);
        g
    }
    fn unuse_gateway(&mut self, g: u32) {
        let gateway = &mut self.gateways[g as usize];
        gateway.users -= 1;
        if gateway.users == 0 {
            self.unused_gateways.push(g);
        }
    }
    /// All classes were looked at, so nobody refers to gateways without a route any more.
    pub fn drop_unused_gateways(&mut self) {
        for g in std::mem::take(&mut self.unused_gateways) {
            let Gateway { at, users: 0, .. } = self.gateways[g as usize] else { continue };
            // It may be here twice.
            if self.gateway_index.get(&at) == Some(&g) {
                self.gateway_index.remove(&at);
                self.free_gateways.push(g);
            }
        }
    }
    pub fn gateway(&self, h: &ClassHop) -> &Gateway {
        &self.gateways[h.gateway as usize]
    }
    pub fn route_hop(&self, h: &ClassHop) -> RouteHop {
        let NextHop { iface, address } = self.gateway(h).at;
        RouteHop { gateway: address, iface, weight: h.weight, onlink: h.onlink }
    }
    pub fn all_gateways(&self) -> std::ops::Range<u32> {
        0..self.gateways.len() as u32
    }
    /// Is the router behind any of the gateways?
    pub fn has_router(&self, id: u32) -> bool {
        self.gateways.iter().any(|g| g.router.as_ref().is_some_and(|r| r.id == id))
    }
    /// Find the routers behind the given gateways again. Marks all classes whose gateways have changed.
    pub fn resolve(
        &mut self,
        which: impl Iterator<Item = u32>,
        mut router: impl FnMut(NextHop) -> Option<Rc<Neighbor>>,
    ) {
        let mut changed = Bmap::new();
        let mut is_any = false;
        for g in which {
            let gateway = &mut self.gateways[g as usize];
            let new = router(gateway.at);
            if new != gateway.router {
                gateway.router = new;
                changed.set(g);
                is_any = true;
            }
        }
        if is_any {
            let is_changed = |class: &Class| match &class.route {
                ClassRoute::Via { hops, .. } => hops.iter().any(|h| changed.test(h.gateway)),
                _ => false,
            };
            let all = self.iter().filter(|(_, class)| is_changed(class));
            all.map(|(c, _)| c).collect::<Vec<_>>().into_iter().for_each(|c| self.mark(c));
        }
    }
}

/// A label for a packet which gets one.
pub fn on_packet(label: u32) -> Option<u32> {
    Some(label).filter(|l| *l != MPLS_NULL)
}
