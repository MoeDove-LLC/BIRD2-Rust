//! Routes to be merged into one.

use bird_core::filter::KeyBytes;
use bird_core::lib::list::CompactVec;
use bird_core::prelude::*;

/// What routes of a group have in common.
#[derive(PartialEq, Eq, Hash)]
pub struct Key {
    /// Network of the merged route
    pub net: NetAddr,
    pub values: KeyBytes,
}

/// Set of routes, which remembers the order of their arrival. Each has a number, higher
/// than those which came before.
pub enum Routes {
    /// Most groups are like that.
    One(u64, Rte),
    More(More),
}
pub enum More {
    /// Routes with the network of the group, or none.
    Few(CompactVec<(u64, Rte)>),
    Large(Box<Large>),
}
impl Default for Routes {
    fn default() -> Routes {
        Routes::More(More::Few(CompactVec::default()))
    }
}
/// Removal of a route moves all later ones, so there must not be more of them.
const MAX_FEW: usize = 32;

/// A group of an aggregated network may be large, therefore a removed route just
/// leaves an empty slot at first.
#[derive(Default)]
pub struct Large {
    /// Routes sorted by numbers. `None` is an empty slot.
    slots: Vec<(u64, Option<Rte>)>,
    /// Their networks, unless all of them have that of the group.
    nets: Vec<NetAddr>,
    count: usize,
}

impl Large {
    fn position(&self, number: u64) -> Option<usize> {
        self.slots.binary_search_by_key(&number, |s| s.0).ok()
    }
    fn push(&mut self, number: u64, n: Option<NetAddr>, r: Rte) {
        self.slots.push((number, Some(r)));
        self.nets.extend(n);
        self.count += 1;
    }
    fn remove(&mut self, number: u64) {
        let slot = self.position(number).and_then(|i| self.slots[i].1.take());
        self.count -= usize::from(slot.is_some());
        if self.slots.len() > 2 * self.count {
            let mut slots = self.slots.iter();
            self.nets.retain(|_| slots.next().is_some_and(|s| s.1.is_some()));
            self.slots.retain(|s| s.1.is_some());
            self.nets.shrink_to(2 * self.nets.len());
            self.slots.shrink_to(2 * self.slots.len());
        }
    }
}

impl Routes {
    pub fn len(&self) -> usize {
        match self {
            Routes::One(..) => 1,
            Routes::More(More::Few(l)) => l.len(),
            Routes::More(More::Large(l)) => l.count,
        }
    }
    /// Add a route. Either all routes come with a network, or none does.
    pub fn push(&mut self, number: u64, n: Option<NetAddr>, r: Rte) {
        let more = match std::mem::take(self) {
            Routes::One(old, first) => More::Few([(old, first)].into()),
            Routes::More(m) => m,
        };
        *self = match more {
            More::Few(l) if l.is_empty() && n.is_none() => Routes::One(number, r),
            More::Few(mut l) if l.len() < MAX_FEW && n.is_none() => {
                l.push((number, r));
                Routes::More(More::Few(l))
            }
            more => {
                let mut large = match more {
                    More::Large(l) => l,
                    More::Few(few) => {
                        let mut l = Box::<Large>::default();
                        few.into_iter().for_each(|(number, r)| l.push(number, None, r));
                        l
                    }
                };
                large.push(number, n, r);
                Routes::More(More::Large(large))
            }
        };
    }
    pub fn get(&self, number: u64) -> Option<&Rte> {
        match self {
            Routes::One(n, r) => (*n == number).then_some(r),
            Routes::More(More::Few(l)) => l.iter().find(|r| r.0 == number).map(|r| &r.1),
            Routes::More(More::Large(l)) => l.slots[l.position(number)?].1.as_ref(),
        }
    }
    pub fn remove(&mut self, number: u64) {
        match self {
            Routes::One(n, _) if *n == number => *self = Routes::default(),
            Routes::One(..) => {}
            Routes::More(More::Few(l)) => {
                l.retain(|r| r.0 != number);
                if l.len() == 1 {
                    if let Some((n, r)) = l.pop() {
                        *self = Routes::One(n, r);
                    }
                }
            }
            Routes::More(More::Large(l)) => {
                l.remove(number);
                if l.count == 0 {
                    *self = Routes::default();
                }
            }
        }
    }
    pub fn newest(&self) -> Option<&Rte> {
        match self {
            Routes::One(_, r) => Some(r),
            Routes::More(More::Few(l)) => l.last().map(|r| &r.1),
            Routes::More(More::Large(l)) => l.slots.iter().rev().find_map(|s| s.1.as_ref()),
        }
    }
    pub fn iter(&self) -> impl Iterator<Item = &Rte> {
        let (one, few, large) = match self {
            Routes::One(_, r) => (Some(r), None, None),
            Routes::More(More::Few(l)) => (None, Some(l.iter()), None),
            Routes::More(More::Large(l)) => (None, None, Some(l.slots.iter())),
        };
        let few = few.into_iter().flatten().map(|r| &r.1);
        one.into_iter().chain(few).chain(large.into_iter().flatten().filter_map(|s| s.1.as_ref()))
    }
    /// Is any network more specific than that of the group?
    pub fn are_aggregated(&self, n: &NetAddr) -> bool {
        let Routes::More(More::Large(l)) = self else { return false };
        l.slots.iter().zip(&l.nets).any(|(s, net)| s.1.is_some() && net != n)
    }
    /// Routes from the newest one, with the network `n` unless they have their own.
    pub fn list(&self, n: &NetAddr) -> Rc<[(NetAddr, Rte)]> {
        match self {
            Routes::One(_, r) => Rc::new([(n.clone(), r.clone())]),
            Routes::More(More::Few(l)) => l.iter().rev().map(|(_, r)| (n.clone(), r.clone())).collect(),
            Routes::More(More::Large(l)) => {
                let net = |i| l.nets.get(i).unwrap_or(n).clone();
                let slots = l.slots.iter().enumerate().rev();
                slots.filter_map(|(i, s)| Some((net(i), s.1.clone()?))).collect()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// All forms behave as a simple list.
    #[test]
    fn forms_of_a_group() {
        let src = Rc::new(RteSrc {
            proto: ProtoId::NONE,
            class: &bird_testkit::DUMMY,
            private_id: 0,
            global_id: 1,
            info: Default::default(),
            proto_name: std::cell::RefCell::new("test".into()),
        });
        let route = |metric: u32| {
            let mut a = Rta::new(Rts::Static, Scope::Universe, Rtd::Blackhole);
            a.igp_metric = metric;
            Rte::new(a, &src)
        };
        let net = |i: u64| NetAddr::Ip4 { prefix: Ip4(i as u32), pxlen: 32 };
        for own_nets in [false, true] {
            let (mut routes, mut model) = (Routes::default(), Vec::<u64>::new());
            let mut seed = 1u32;
            let mut random = |max: usize| {
                seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
                (seed >> 16) as usize % max
            };
            for number in 1..2000 {
                // It grows, falls and grows again.
                let is_growing = number % 400 < 250;
                if random(10) < if is_growing { 7 } else { 2 } || model.is_empty() {
                    routes.push(number, own_nets.then(|| net(number)), route(number as u32));
                    model.push(number);
                } else {
                    let number = model.remove(random(model.len()));
                    routes.remove(number);
                    routes.remove(number);
                }
                let list = routes.list(&net(0));
                let metrics: Vec<u64> = list.iter().map(|(_, r)| r.attrs.igp_metric.into()).collect();
                assert!(metrics.iter().eq(model.iter().rev()), "{metrics:?} {model:?}");
                assert!(list.iter().zip(metrics).all(|((n, _), m)| *n == net(if own_nets { m } else { 0 })));
                assert_eq!(routes.len(), model.len());
                let newest = routes.newest().map(|r| u64::from(r.attrs.igp_metric));
                assert_eq!(newest, model.last().copied());
                assert_eq!(routes.get(number).is_some(), model.contains(&number));
            }
        }
    }
}
