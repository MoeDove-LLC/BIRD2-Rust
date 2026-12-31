//! Routes of a network.

use super::Rte;
use bird_lib::prefetch::prefetch;
use smallvec::SmallVec;
use std::ops::{Index, IndexMut};
use std::rc::Rc;

/// List of routes of a network. The first one, which is the best one, is in the list itself:
/// most networks have no other and need no more memory. A few others are linked as in the
/// original, and many of them are in an array.
///
/// Links do not move routes to a larger block when others come. Pages with blocks left behind
/// by arrays would be free only after the last network of them has got another route, and a
/// table received from one more neighbor would need its size twice for a while. But the
/// processor waits for the memory at every link, so there must not be many of them.
///
/// Places of routes are numbers. A walk to one is short in comparison to what is done with it.
#[derive(Default)]
pub struct Routes {
    /// There is no other route without the first one.
    first: Option<Rte>,
    others: Link,
}
type Link = Option<Box<Node>>;
enum Node {
    One { route: Rte, next: Link },
    /// All routes except for the first one, without any links. It is shared with copies of the
    /// list until one of them changes: a copy is made for most changes in a table with some
    /// protocols, and usually dropped before the next change.
    Array(Rc<Vec<Rte>>),
}
/// Largest number of linked routes
const MAX_LINKED: usize = 8;
/// An array with so few routes is replaced by links.
const MIN_ARRAY: usize = 4;

impl Routes {
    pub const fn new() -> Routes {
        Routes { first: None, others: None }
    }
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.first.is_none()
    }
    /// Counts all routes.
    pub fn len(&self) -> usize {
        self.iter().count()
    }
    /// The route, if there is just one.
    #[inline]
    pub fn sole(&self) -> Option<&Rte> {
        self.first.as_ref().filter(|_| self.others.is_none())
    }
    #[inline]
    pub fn first(&self) -> Option<&Rte> {
        self.first.as_ref()
    }
    #[inline]
    pub fn first_mut(&mut self) -> Option<&mut Rte> {
        self.first.as_mut()
    }
    #[inline]
    pub fn iter(&self) -> Iter<'_> {
        Iter { first: self.first.as_ref(), link: self.others.as_deref(), array: Default::default() }
    }
    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut Rte> {
        let mut link = self.others.as_deref_mut();
        let mut array = std::slice::IterMut::default();
        let others = std::iter::from_fn(move || match link.take() {
            Some(Node::One { route, next }) => {
                link = next.as_deref_mut();
                Some(route)
            }
            Some(Node::Array(a)) => {
                array = Rc::make_mut(a).iter_mut();
                array.next()
            }
            None => array.next(),
        });
        self.first.iter_mut().chain(others)
    }
    /// Routes before invalid ones, which are at the end.
    #[inline]
    pub fn valid(&self) -> std::iter::TakeWhile<Iter<'_>, fn(&&Rte) -> bool> {
        self.iter().take_while(|r| r.is_valid())
    }
    pub fn get(&self, i: usize) -> Option<&Rte> {
        match self.others.as_deref() {
            Some(Node::Array(a)) if i > 0 => a.get(i - 1),
            _ => self.iter().nth(i),
        }
    }
    pub fn get_mut(&mut self, i: usize) -> Option<&mut Rte> {
        if i > 0 && matches!(self.others.as_deref(), Some(Node::Array(_))) {
            return self.array()?.get_mut(i - 1);
        }
        self.iter_mut().nth(i)
    }
    /// Place of the last route which fulfills the condition.
    pub fn last_position(&self, f: impl Fn(&Rte) -> bool) -> Option<usize> {
        if let Some(Node::Array(a)) = self.others.as_deref() {
            if let Some(i) = a.iter().rposition(&f) {
                return Some(i + 1);
            }
        }
        self.iter().take(1 + MAX_LINKED).enumerate().filter(|(_, r)| f(r)).last().map(|(i, _)| i)
    }

    fn array(&mut self) -> Option<&mut Vec<Rte>> {
        match self.others.as_deref_mut() {
            Some(Node::Array(a)) => Some(Rc::make_mut(a)),
            _ => None,
        }
    }
    /// The link to the route at a place, which is not the first one. There must not be an array.
    fn link(&mut self, i: usize) -> &mut Link {
        let mut link = &mut self.others;
        for _ in 1..i {
            let Some(Node::One { next, .. }) = link.as_deref_mut() else { panic!("the list is too short") };
            link = next;
        }
        link
    }
    /// Put a route before the one which is at the place now.
    ///
    /// # Panics
    /// When the list is shorter.
    pub fn insert(&mut self, i: usize, route: Rte) {
        if i == 0 {
            if let Some(old) = self.first.replace(route) {
                self.insert(1, old);
            }
            return;
        }
        assert!(self.first.is_some());
        if let Some(a) = self.array() {
            if a.len() == a.capacity() {
                a.reserve_exact(a.len() / 2);
            }
            return a.insert(i - 1, route);
        }
        let link = self.link(i);
        *link = Some(Box::new(Node::One { route, next: link.take() }));
        if self.iter().nth(1 + MAX_LINKED).is_some() {
            let mut array = Vec::with_capacity(2 * MAX_LINKED);
            array.extend(std::iter::from_fn(|| take_from(&mut self.others)));
            self.others = Some(Box::new(Node::Array(Rc::new(array))));
        }
    }
    /// Put a route behind all valid ones.
    pub fn insert_behind_valid(&mut self, route: Rte) {
        self.insert(self.valid().count(), route)
    }
    pub fn push(&mut self, route: Rte) {
        self.insert(self.len(), route)
    }
    /// # Panics
    /// When there is no such route.
    pub fn remove(&mut self, i: usize) -> Rte {
        if i == 0 {
            return self.take_first().expect("there is a route");
        }
        let Some(a) = self.array() else { return take_from(self.link(i)).expect("the list is long enough") };
        let removed = a.remove(i - 1);
        if a.len() <= MIN_ARRAY {
            self.others = linked(std::mem::take(a));
        } else if a.len() < a.capacity() / 4 {
            a.shrink_to(2 * a.len());
        }
        removed
    }
    /// Remove the first route, so the next one takes its place.
    pub fn take_first(&mut self) -> Option<Rte> {
        let next = self.others.is_some().then(|| self.remove(1));
        std::mem::replace(&mut self.first, next)
    }
    /// Move a route to a place closer to the beginning. Blocks of memory stay in the list.
    pub fn move_up(&mut self, from: usize, to: usize) {
        debug_assert!(to <= from);
        if to == from {
            return;
        }
        if to == 0 {
            self.move_up(from, 1);
            let second = match self.others.as_deref_mut() {
                Some(Node::One { route, .. }) => Some(route),
                Some(Node::Array(a)) => Rc::make_mut(a).first_mut(),
                None => None,
            };
            if let (Some(first), Some(second)) = (&mut self.first, second) {
                std::mem::swap(first, second);
            }
            return;
        }
        if let Some(a) = self.array() {
            return a[to - 1..from].rotate_right(1);
        }
        let link = self.link(from);
        let mut node = link.take();
        if let Some(Node::One { next, .. }) = node.as_deref_mut() {
            *link = next.take();
            let link = self.link(to);
            *next = link.take();
            *link = node;
        }
    }
    /// Load the first routes, then all attributes of the best one.
    #[inline]
    pub(super) fn prefetch(&self, step: u32) {
        match (step, &self.first, self.others.as_deref()) {
            (0, Some(r), others) => {
                prefetch(Rc::as_ptr(&r.attrs));
                others.into_iter().for_each(|n| prefetch(n));
            }
            (1, _, Some(Node::One { next, .. })) => next.iter().for_each(|n| prefetch(&**n)),
            (1, _, Some(Node::Array(a))) => prefetch(Rc::as_ptr(a)),
            (2, Some(r), _) => r.attrs.eattrs.prefetch(),
            (3, Some(r), _) => r.attrs.eattrs.prefetch_values(),
            _ => {}
        }
    }
    /// Size of the block of memory for each linked route.
    pub const SIZE_OF_OTHERS: usize = size_of::<Node>();
}
const _: () = assert!(Routes::SIZE_OF_OTHERS == 40);

fn take_from(link: &mut Link) -> Option<Rte> {
    let Node::One { route, next } = *link.take()? else { panic!("a list of links has no array") };
    *link = next;
    Some(route)
}
fn linked(routes: impl IntoIterator<Item = Rte, IntoIter: DoubleEndedIterator>) -> Link {
    routes.into_iter().rev().fold(None, |next, route| Some(Box::new(Node::One { route, next })))
}

impl Index<usize> for Routes {
    type Output = Rte;
    fn index(&self, i: usize) -> &Rte {
        self.get(i).expect("place of a route is valid")
    }
}
impl IndexMut<usize> for Routes {
    fn index_mut(&mut self, i: usize) -> &mut Rte {
        self.get_mut(i).expect("place of a route is valid")
    }
}
impl FromIterator<Rte> for Routes {
    fn from_iter<I: IntoIterator<Item = Rte>>(routes: I) -> Routes {
        let mut routes = routes.into_iter();
        let first = routes.next();
        // Most networks have no other route, and the list below is large.
        let Some(second) = routes.next() else { return Routes { first, others: None } };
        let others: SmallVec<[Rte; MAX_LINKED]> = std::iter::once(second).chain(routes).collect();
        let others = match others.len() {
            0..=MAX_LINKED => linked(others),
            _ => Some(Box::new(Node::Array(Rc::new(others.into_vec())))),
        };
        Routes { first, others }
    }
}
impl From<Rte> for Routes {
    fn from(route: Rte) -> Routes {
        Routes { first: Some(route), others: None }
    }
}
impl Clone for Routes {
    fn clone(&self) -> Routes {
        match self.others.as_deref() {
            Some(Node::Array(a)) => {
                Routes { first: self.first.clone(), others: Some(Box::new(Node::Array(a.clone()))) }
            }
            _ => self.iter().cloned().collect(),
        }
    }
}
impl std::fmt::Debug for Routes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self).finish()
    }
}

#[derive(Clone)]
pub struct Iter<'a> {
    first: Option<&'a Rte>,
    link: Option<&'a Node>,
    array: std::slice::Iter<'a, Rte>,
}
impl<'a> Iterator for Iter<'a> {
    type Item = &'a Rte;
    #[inline]
    fn next(&mut self) -> Option<&'a Rte> {
        // Memory of another route is not read before it is wanted.
        if self.first.is_some() {
            return self.first.take();
        }
        match self.link.take() {
            Some(Node::One { route, next }) => {
                self.link = next.as_deref();
                Some(route)
            }
            Some(Node::Array(a)) => {
                self.array = a.iter();
                self.array.next()
            }
            None => self.array.next(),
        }
    }
}
impl<'a> IntoIterator for &'a Routes {
    type Item = &'a Rte;
    type IntoIter = Iter<'a>;
    fn into_iter(self) -> Iter<'a> {
        self.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attrs::{Rta, RteSrc, Rtd, Rts};
    use crate::proto::ProtoId;
    use bird_lib::Scope;
    use std::cell::RefCell;

    fn route(attrs: &Rc<Rta>, src: &Rc<RteSrc>, id: u32) -> Rte {
        Rte { id, ..Rte::new(attrs.clone(), src) }
    }
    fn some_origin() -> (Rc<Rta>, Rc<RteSrc>) {
        let src = RteSrc {
            proto: ProtoId::NONE,
            class: &crate::testutil::DUMMY,
            private_id: 0,
            global_id: 0,
            info: RefCell::new(None),
            proto_name: RefCell::new("".into()),
        };
        (Rc::new(Rta::new(Rts::Static, Scope::Universe, Rtd::Unreachable)), Rc::new(src))
    }

    /// Random changes have the same result as those of an array, nothing leaks, and a copy stays
    /// as it was.
    #[test]
    fn same_as_array() {
        let (attrs, src) = some_origin();
        let mut state = 1u64;
        let mut random = |below: usize| {
            state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (state >> 33) as usize % below
        };
        let (mut list, mut model) = (Routes::new(), Vec::new());
        let mut copy = (Routes::new(), Vec::new());
        let mut kinds = [0; 2];
        for id in 0..40_000 {
            let len = model.len();
            // Up to 8 other routes are linked, and arrays with up to 4 become linked again.
            let limit = if id / 100 % 2 == 0 { 30 } else { 3 };
            match random(7) {
                0 | 1 if len < limit => {
                    let i = random(len + 1);
                    list.insert(i, route(&attrs, &src, id));
                    model.insert(i, id);
                }
                2 if len > 0 => {
                    let i = random(len);
                    let is_shorter = len > limit;
                    (0..if is_shorter { 5.min(len - i) } else { 1 }).for_each(|_| assert_eq!(list.remove(i).id, model.remove(i)));
                }
                3 if len > 0 => {
                    let from = random(len);
                    let to = random(from + 1);
                    list.move_up(from, to);
                    model[to..=from].rotate_right(1);
                }
                4 if len > 0 => {
                    let i = random(len);
                    list[i] = route(&attrs, &src, id);
                    model[i] = id;
                }
                6 if len < limit => {
                    let i = list.valid().count();
                    list.insert_behind_valid(route(&attrs, &src, id));
                    model.insert(i, id);
                }
                5 => {
                    assert!(copy.0.iter().map(|r| r.id).eq(copy.1.iter().copied()));
                    copy = (list.clone(), model.clone());
                    if id % 2 == 0 {
                        // The changes to come concern the other one.
                        std::mem::swap(&mut list, &mut copy.0);
                    }
                    list.iter_mut().for_each(|r| r.flags.set(super::super::RteFlags::FILTERED, r.id % 5 == 0));
                }
                _ => {}
            }
            assert!(list.iter().map(|r| r.id).eq(model.iter().copied()));
            assert_eq!((list.len(), list.is_empty()), (model.len(), model.is_empty()));
            assert_eq!(list.sole().map(|r| r.id), model.first().copied().filter(|_| model.len() == 1));
            assert_eq!(list.first().map(|r| r.id), model.first().copied());
            assert_eq!(list.get(3).map(|r| r.id), model.get(3).copied());
            assert_eq!(list.last_position(|r| r.id % 3 == 0), model.iter().rposition(|id| id % 3 == 0));
            let valid = model.iter().zip(&list).take_while(|(_, r)| r.is_valid()).count();
            assert_eq!(list.valid().count(), valid);
            let is_array = matches!(list.others.as_deref(), Some(Node::Array(_)));
            assert!(if is_array { model.len() > 1 + MIN_ARRAY } else { model.len() <= 1 + MAX_LINKED });
            kinds[is_array as usize] += 1;
        }
        assert!(kinds.iter().all(|k| *k > 5000), "{kinds:?}");
        drop((list, copy));
        assert_eq!((Rc::strong_count(&attrs), Rc::strong_count(&src)), (1, 1));
    }

    /// The time of changes at the end does not grow with the number of routes.
    #[test]
    fn many_routes() {
        const COUNT: u32 = 200_000;
        let (attrs, src) = some_origin();
        let mut list = Routes::new();
        for id in 0..COUNT {
            list.insert(id as usize, route(&attrs, &src, id));
        }
        let mut copy = list.clone();
        assert!(copy.iter().map(|r| r.id).eq(0..COUNT));
        while let Some(i) = copy.last_position(|_| true) {
            assert_eq!(copy.remove(i).id, i as u32);
        }
        assert!(copy.is_empty());
        drop((list, copy));
        assert_eq!(Rc::strong_count(&attrs), 1);
    }
}
