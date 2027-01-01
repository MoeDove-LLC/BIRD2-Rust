//! Classes and the next hops of their routes.
//!
//! A class has a number, by which everything else refers to it: labels of neighbors are arrays and
//! their states are bitmaps ([`crate::exchange`]). It exists while there is a route or somebody has a
//! label for it. The next hops of all routes are in one list ([`Gateways`]), and each of them knows its neighbor.

use crate::exchange::Extra;
use crate::options::RouteHop;
use bird_core::paths::{GatewayHop, Gateways, KeyIndex, Keyed, Slab, WorkList};
use bird_lib::{IpAddr, NetAddr};
use hashbrown::HashMap;
use smallvec::SmallVec;
use std::rc::Rc;

/// Where a network is, according to the routing table.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Route {
    /// An address of ours or a network of an interface of ours.
    Local,
    /// Without next hops it is no route. `metric` goes to the path unchanged.
    Via { hops: SmallVec<[RouteHop; 1]>, metric: u32 },
}

#[derive(PartialEq, Eq)]
pub(crate) enum ClassRoute {
    None,
    Local,
    Via { hops: SmallVec<[GatewayHop; 2]>, metric: u32 },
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

impl Keyed for Class {
    type Key = NetAddr;
    fn key(&self) -> &NetAddr {
        &self.net
    }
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
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub(crate) enum Way {
    /// It does not speak LDP.
    Foreign,
    /// We have not listened long enough to say that it does not.
    Unknown,
    /// It does, but labels cannot be used: there is no session, or it does not switch labels
    /// on this link.
    #[default]
    Closed,
    /// Number of the neighbor.
    Open(u32),
}

#[derive(Default)]
pub(crate) struct Database {
    classes: Slab<Class>,
    index: KeyIndex,
    /// Classes by our labels.
    labels: HashMap<u32, u32>,
    /// Classes to be looked at
    queue: WorkList,
    pub gateways: Gateways<Way>,
    /// Neighbors with this address. There should be one of them.
    owners: HashMap<IpAddr, SmallVec<[u32; 2]>>,
}

impl Database {
    pub fn len(&self) -> usize {
        self.classes.len()
    }
    /// All numbers are lower than this one.
    pub fn end(&self) -> u32 {
        self.classes.end()
    }
    pub fn get(&self, c: u32) -> Option<&Class> {
        self.classes.get(c)
    }
    pub fn get_mut(&mut self, c: u32) -> Option<&mut Class> {
        self.classes.get_mut(c)
    }
    pub fn iter(&self) -> impl Iterator<Item = (u32, &Class)> {
        self.classes.iter()
    }
    pub fn find(&self, net: &NetAddr) -> Option<u32> {
        self.index.find(&self.classes, net)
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
        self.index.add(&mut self.classes, class)
    }
    /// Remove a class which nobody uses.
    pub fn remove(&mut self, c: u32) {
        self.index.remove(&mut self.classes, c);
    }

    /// Give our label to a class, or take it back.
    pub fn set_label(&mut self, c: u32, label: Option<u32>) {
        let Some(class) = self.classes.get_mut(c) else { return };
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
        self.classes.into_values()
    }

    /// The class has to be looked at, see [`Self::next_changed`].
    pub fn mark(&mut self, c: u32) {
        self.queue.add(c);
    }
    pub fn is_marked(&self, c: u32) -> bool {
        self.queue.has(c)
    }
    pub fn next_changed(&mut self) -> Option<u32> {
        self.queue.take_next()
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
                let hops = hops.iter().map(|h| self.gateways.hop(h)).collect();
                ClassRoute::Via { hops, metric: *metric }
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
            hops.iter().for_each(|h| self.gateways.leave(h));
            self.gateways.drop_unused();
        }
    }

    /// Find the routers behind new gateways, or behind all of them, from the neighbors which have announced their
    /// address. Marks all classes whose gateways have changed.
    pub fn resolve(&mut self, all: bool, mut way: impl FnMut(&[u32], IpAddr, u32) -> Way) {
        let Database { gateways, owners, classes, queue, .. } = self;
        let owners = |a: IpAddr| owners.get(&a).map_or(&[][..], |o| o);
        let Some(changed) = gateways.resolve(all, |a, iface| way(owners(a), a, iface)) else { return };
        let is_changed = |class: &Class| match &class.route {
            ClassRoute::Via { hops, .. } => hops.iter().any(|h| changed.test(h.gateway)),
            _ => false,
        };
        classes.iter().filter(|(_, class)| is_changed(class)).for_each(|(c, _)| queue.add(c));
    }
    /// Is the neighbor a next hop of the class?
    pub fn uses(&self, c: u32, n: u32) -> bool {
        match self.get(c).map(|class| &class.route) {
            Some(ClassRoute::Via { hops, .. }) => {
                hops.iter().any(|h| self.gateways.get(h).way == Way::Open(n))
            }
            _ => false,
        }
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
