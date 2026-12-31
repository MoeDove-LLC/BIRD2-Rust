//! Classes and the next hops of their routes.
//!
//! A class has a number, by which everything else refers to it: labels of neighbors are arrays and
//! their states are bitmaps ([`crate::exchange`]). It exists while there is a route or somebody has a
//! label for it. The next hops of all routes are in one list, as many routes have the same.
//! Each of them knows its neighbor, so a route finds the labels without any search.

use crate::exchange::Extra;
use bird_lib::bits::Bmap;
use bird_lib::{IpAddr, NetAddr};
use hashbrown::{DefaultHashBuilder, HashMap, HashTable};
use smallvec::SmallVec;
use std::collections::VecDeque;
use std::hash::BuildHasher;
use std::rc::Rc;

/// Next hop of a route, as the routing table has it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RouteHop {
    pub gateway: IpAddr,
    pub iface: u32,
    pub weight: u8,
    pub onlink: bool,
}

/// Where a network is, according to the routing table.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Route {
    /// An address of ours or a network of an interface of ours.
    Local,
    /// Without next hops it is no route. `metric` goes to the path unchanged.
    Via { hops: SmallVec<[RouteHop; 1]>, metric: u32 },
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct ClassHop {
    /// Number in the list of gateways.
    pub gateway: u32,
    pub weight: u8,
    pub onlink: bool,
}

#[derive(PartialEq, Eq)]
pub(crate) enum ClassRoute {
    None,
    Local,
    Via { hops: SmallVec<[ClassHop; 2]>, metric: u32 },
}

/// What is announced together with a label.
#[derive(Clone, PartialEq, Default)]
pub(crate) struct Attributes {
    pub hops: Option<u8>,
    pub extra: Option<Rc<Extra>>,
}

pub(crate) struct Class {
    pub net: NetAddr,
    pub route: ClassRoute,
    /// The label for packets from others. It stays while there is a route, so neighbors need no
    /// new one when the route changes (RFC 3478 3.3), or while somebody has it.
    pub label: Option<u32>,
    /// What neighbors are told: the label above or a null label.
    pub announced: Option<u32>,
    pub attributes: Attributes,
    /// Number of neighbors which have our label.
    pub holders: u32,
    /// Number of other reasons for the class to exist: labels of neighbors, requests, and labels which
    /// we may have to ask for.
    pub users: u32,
    /// The path and the entry for the label which were given to the outside exist.
    pub has_path: bool,
    pub has_entry: bool,
    /// The next hops are new: neighbors which refused a label are asked again.
    pub is_moved: bool,
}

impl Class {
    /// Neither we nor neighbors need the label.
    pub fn is_label_free(&self) -> bool {
        self.holders == 0 && self.route == ClassRoute::None
    }
    /// Our own networks have a null label instead.
    pub fn needs_label(&self) -> bool {
        self.label.is_none() && matches!(self.route, ClassRoute::Via { .. })
    }
}

/// The router behind a next hop.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Way {
    /// It does not speak LDP.
    Foreign,
    /// It does, but labels cannot be used: there is no session, or it does not switch labels
    /// on this link.
    Closed,
    /// Number of the neighbor.
    Open(u32),
}

pub(crate) struct Gateway {
    pub addr: IpAddr,
    pub iface: u32,
    pub way: Way,
    users: u32,
}

#[derive(Default)]
pub(crate) struct Database {
    classes: Vec<Option<Class>>,
    free: Vec<u32>,
    index: HashTable<u32>,
    hasher: DefaultHashBuilder,
    /// Classes by our labels.
    labels: HashMap<u32, u32>,
    /// Classes to be looked at, in order and as a set.
    queue: VecDeque<u32>,
    is_queued: Bmap,
    gateways: Vec<Gateway>,
    free_gateways: Vec<u32>,
    gateway_index: HashMap<(IpAddr, u32), u32>,
    /// Gateways whose way is not known yet.
    pub new_gateways: Vec<u32>,
    /// Neighbors with this address. There should be one of them.
    owners: HashMap<IpAddr, SmallVec<[u32; 2]>>,
}

impl Database {
    pub fn len(&self) -> usize {
        self.classes.len() - self.free.len()
    }
    /// All numbers are lower than this one.
    pub fn end(&self) -> u32 {
        self.classes.len() as u32
    }
    pub fn get(&self, c: u32) -> Option<&Class> {
        self.classes.get(c as usize)?.as_ref()
    }
    pub fn get_mut(&mut self, c: u32) -> Option<&mut Class> {
        self.classes.get_mut(c as usize)?.as_mut()
    }
    pub fn iter(&self) -> impl Iterator<Item = (u32, &Class)> {
        self.classes.iter().enumerate().filter_map(|(c, class)| Some((c as u32, class.as_ref()?)))
    }
    pub fn find(&self, net: &NetAddr) -> Option<u32> {
        let hash = self.hasher.hash_one(net);
        self.index.find(hash, |c| self.get(*c).is_some_and(|class| class.net == *net)).copied()
    }
    /// The class of the network, which is created when there is none.
    pub fn create(&mut self, net: &NetAddr) -> u32 {
        if let Some(c) = self.find(net) {
            return c;
        }
        let class = Class {
            net: net.clone(),
            route: ClassRoute::None,
            label: None,
            announced: None,
            attributes: Attributes::default(),
            holders: 0,
            users: 0,
            has_path: false,
            has_entry: false,
            is_moved: false,
        };
        let c = self.free.pop().unwrap_or(self.classes.len() as u32);
        match self.classes.get_mut(c as usize) {
            Some(place) => *place = Some(class),
            None => self.classes.push(Some(class)),
        }
        let Database { index, hasher, classes, .. } = self;
        let hash_of = |c: &u32| {
            let class = classes.get(*c as usize).and_then(|class| class.as_ref());
            class.map_or(0, |class| hasher.hash_one(&class.net))
        };
        index.insert_unique(hasher.hash_one(net), c, hash_of);
        c
    }
    /// Remove a class which nobody uses.
    pub fn remove(&mut self, c: u32) {
        let Some(class) = self.classes.get_mut(c as usize).and_then(Option::take) else { return };
        let hash = self.hasher.hash_one(&class.net);
        if let Ok(entry) = self.index.find_entry(hash, |other| *other == c) {
            entry.remove();
        }
        self.free.push(c);
    }

    /// Give our label to a class, or take it back.
    pub fn set_label(&mut self, c: u32, label: Option<u32>) {
        let Some(class) = self.classes.get_mut(c as usize).and_then(Option::as_mut) else { return };
        if let Some(old) = std::mem::replace(&mut class.label, label) {
            self.labels.remove(&old);
        }
        if let Some(label) = label {
            self.labels.insert(label, c);
        }
    }
    pub fn find_label(&self, label: u32) -> Option<&Class> {
        self.get(*self.labels.get(&label)?)
    }
    pub fn into_classes(self) -> impl Iterator<Item = Class> {
        self.classes.into_iter().flatten()
    }

    /// The class has to be looked at, see [`Self::next_changed`].
    pub fn mark(&mut self, c: u32) {
        if !self.is_queued.test(c) {
            self.is_queued.set(c);
            self.queue.push_back(c);
        }
    }
    pub fn is_marked(&self, c: u32) -> bool {
        self.is_queued.test(c)
    }
    pub fn next_changed(&mut self) -> Option<u32> {
        let c = self.queue.pop_front()?;
        self.is_queued.clear(c);
        Some(c)
    }
    /// One user more, and one less.
    pub fn hold(&mut self, c: u32) {
        if let Some(class) = self.get_mut(c) {
            class.users += 1;
        }
    }
    pub fn unhold(&mut self, c: u32) {
        let Some(class) = self.get_mut(c) else { return };
        class.users -= 1;
        if class.users == 0 && class.is_label_free() {
            self.mark(c);
        }
    }
    /// One neighbor more or less has our label.
    pub fn lend(&mut self, c: u32) {
        if let Some(class) = self.get_mut(c) {
            class.holders += 1;
        }
    }
    pub fn get_back(&mut self, c: u32) {
        let Some(class) = self.get_mut(c) else { return };
        class.holders -= 1;
        if class.is_label_free() {
            self.mark(c);
        }
    }

    pub fn set_route(&mut self, net: &NetAddr, route: Option<&Route>) {
        let route = route.filter(|r| !matches!(r, Route::Via { hops, .. } if hops.is_empty()));
        if route.is_none() && self.find(net).is_none() {
            return;
        }
        let c = self.create(net);
        let new = match route {
            None => ClassRoute::None,
            Some(Route::Local) => ClassRoute::Local,
            Some(Route::Via { hops, metric }) => {
                let hops = hops.iter().map(|h| ClassHop {
                    gateway: self.use_gateway(h.gateway, h.iface),
                    weight: h.weight,
                    onlink: h.onlink,
                });
                ClassRoute::Via { hops: hops.collect(), metric: *metric }
            }
        };
        let Some(class) = self.get_mut(c) else { return };
        let is_changed = class.route != new;
        let old = std::mem::replace(&mut class.route, new);
        class.is_moved |= is_changed;
        if is_changed {
            self.mark(c);
        }
        if let ClassRoute::Via { hops, .. } = old {
            hops.iter().for_each(|h| self.unuse_gateway(h.gateway));
        }
    }

    fn use_gateway(&mut self, addr: IpAddr, iface: u32) -> u32 {
        if let Some(g) = self.gateway_index.get(&(addr, iface)) {
            self.gateways[*g as usize].users += 1;
            return *g;
        }
        let gateway = Gateway { addr, iface, way: Way::Closed, users: 1 };
        let g = self.free_gateways.pop().unwrap_or(self.gateways.len() as u32);
        match self.gateways.get_mut(g as usize) {
            Some(place) => *place = gateway,
            None => self.gateways.push(gateway),
        }
        self.gateway_index.insert((addr, iface), g);
        self.new_gateways.push(g);
        g
    }
    fn unuse_gateway(&mut self, g: u32) {
        let gateway = &mut self.gateways[g as usize];
        gateway.users -= 1;
        if gateway.users == 0 {
            self.gateway_index.remove(&(gateway.addr, gateway.iface));
            self.free_gateways.push(g);
        }
    }
    pub fn gateway(&self, h: &ClassHop) -> &Gateway {
        &self.gateways[h.gateway as usize]
    }
    /// Find the ways of the given gateways again. Marks all classes whose gateways have changed.
    pub fn resolve(&mut self, which: impl Iterator<Item = u32>, way: impl Fn(&Database, IpAddr, u32) -> Way) {
        let mut changed = Bmap::new();
        let mut is_any = false;
        for g in which {
            let gateway = &self.gateways[g as usize];
            let new = way(self, gateway.addr, gateway.iface);
            if new != gateway.way {
                self.gateways[g as usize].way = new;
                changed.set(g);
                is_any = true;
            }
        }
        if is_any {
            let is_changed = |class: &Class| match &class.route {
                ClassRoute::Via { hops, .. } => hops.iter().any(|h| changed.test(h.gateway)),
                _ => false,
            };
            let classes: Vec<u32> =
                self.iter().filter(|(_, class)| is_changed(class)).map(|(c, _)| c).collect();
            classes.into_iter().for_each(|c| self.mark(c));
        }
    }
    pub fn all_gateways(&self) -> std::ops::Range<u32> {
        0..self.gateways.len() as u32
    }
    /// Is the neighbor a next hop of the class?
    pub fn uses(&self, c: u32, n: u32) -> bool {
        match self.get(c).map(|class| &class.route) {
            Some(ClassRoute::Via { hops, .. }) => hops.iter().any(|h| self.gateway(h).way == Way::Open(n)),
            _ => false,
        }
    }

    /// Neighbors which have announced this address.
    pub fn owners(&self, a: IpAddr) -> &[u32] {
        self.owners.get(&a).map_or(&[], |o| o)
    }
    pub fn add_owner(&mut self, a: IpAddr, n: u32) {
        let owners = self.owners.entry(a).or_default();
        if !owners.contains(&n) {
            owners.push(n);
        }
    }
    pub fn remove_owner(&mut self, a: IpAddr, n: u32) {
        if let Some(owners) = self.owners.get_mut(&a) {
            owners.retain(|o| *o != n);
            if owners.is_empty() {
                self.owners.remove(&a);
            }
        }
    }
}
