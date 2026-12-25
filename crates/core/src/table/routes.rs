//! Routes of a network.

use super::Rte;
use bird_lib::prefetch::prefetch;
use std::ops::{Index, IndexMut};
use std::rc::Rc;

/// List of routes of a network, linked as in the original. The first one, which is the
/// best one, is in the list itself: most networks have no other and need no more memory.
///
/// A route is never moved to a larger block when others come. Pages with blocks left behind
/// by an array would be free only after the last network of them has got another route, so a
/// table received from one more neighbor would need its size twice for a while.
///
/// Places of routes are numbers. A walk to one is short in comparison to what is done with it.
#[derive(Default)]
pub struct Routes {
    /// There is no other route without the first one.
    first: Option<Rte>,
    others: Link,
}
type Link = Option<Box<Node>>;
struct Node {
    route: Rte,
    next: Link,
}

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
        Iter { next: self.first.as_ref(), others: self.others.as_deref() }
    }
    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut Rte> {
        let mut others = self.others.as_deref_mut();
        let rest = std::iter::from_fn(move || {
            let Node { route, next } = others.take()?;
            others = next.as_deref_mut();
            Some(route)
        });
        self.first.iter_mut().chain(rest)
    }
    /// Routes before invalid ones, which are at the end.
    #[inline]
    pub fn valid(&self) -> std::iter::TakeWhile<Iter<'_>, fn(&&Rte) -> bool> {
        self.iter().take_while(|r| r.is_valid())
    }
    pub fn get(&self, i: usize) -> Option<&Rte> {
        self.iter().nth(i)
    }
    /// Place of the last route which fulfills the condition.
    pub fn last_position(&self, f: impl Fn(&Rte) -> bool) -> Option<usize> {
        self.iter().enumerate().filter(|(_, r)| f(r)).last().map(|(i, _)| i)
    }

    /// The link to the route at a place, which is not the first one.
    fn link(&mut self, i: usize) -> &mut Link {
        let mut link = &mut self.others;
        for _ in 1..i {
            link = &mut link.as_mut().expect("the list is long enough").next;
        }
        link
    }
    /// Put a route before the one which is at the place now.
    ///
    /// # Panics
    /// When the list is shorter.
    pub fn insert(&mut self, i: usize, route: Rte) {
        if i > 0 {
            assert!(self.first.is_some());
            return insert_at(self.link(i), route);
        }
        if let Some(old) = self.first.replace(route) {
            insert_at(&mut self.others, old);
        }
    }
    /// Put a route behind all valid ones. There may be very many of them, so they are passed
    /// just once.
    pub fn insert_behind_valid(&mut self, route: Rte) {
        if !self.first.as_ref().is_some_and(|r| r.is_valid()) {
            return self.insert(0, route);
        }
        let mut link = &mut self.others;
        while link.as_ref().is_some_and(|n| n.route.is_valid()) {
            link = &mut link.as_mut().expect("there is another route").next;
        }
        insert_at(link, route);
    }
    pub fn push(&mut self, route: Rte) {
        self.insert(self.len(), route)
    }
    /// # Panics
    /// When there is no such route.
    pub fn remove(&mut self, i: usize) -> Rte {
        let removed = if i > 0 { take_from(self.link(i)) } else { self.take_first() };
        removed.expect("the list is long enough")
    }
    /// Remove the first route, so the next one takes its place.
    pub fn take_first(&mut self) -> Option<Rte> {
        let next = take_from(&mut self.others);
        std::mem::replace(&mut self.first, next)
    }
    /// Move a route to a place closer to the beginning.
    pub fn move_up(&mut self, from: usize, to: usize) {
        debug_assert!(to <= from);
        if to == from {
            return;
        }
        // Blocks of memory stay in the list, only their order changes.
        let link = self.link(from);
        let mut node = link.take().expect("the list is long enough");
        *link = node.next.take();
        if to > 0 {
            let link = self.link(to);
            node.next = link.take();
            *link = Some(node);
        } else if let Some(first) = &mut self.first {
            std::mem::swap(first, &mut node.route);
            node.next = self.others.take();
            self.others = Some(node);
        }
    }
    /// Load attributes of the first route and the second route to the cache of the
    /// processor, or the third one when it is asked for something `deeper`.
    #[inline]
    pub(super) fn prefetch(&self, deeper: bool) {
        match (&self.first, &self.others) {
            (Some(r), others) if !deeper => {
                prefetch(Rc::as_ptr(&r.attrs));
                others.iter().for_each(|n| prefetch(&**n));
            }
            (_, Some(n)) => n.next.iter().for_each(|n| prefetch(&**n)),
            _ => {}
        }
    }
    /// Size of the block of memory for each route except the first one.
    pub const SIZE_OF_OTHERS: usize = size_of::<Node>();
}
fn insert_at(link: &mut Link, route: Rte) {
    *link = Some(Box::new(Node { route, next: link.take() }));
}
fn take_from(link: &mut Link) -> Option<Rte> {
    let Node { route, next } = *link.take()?;
    *link = next;
    Some(route)
}

impl Drop for Routes {
    /// One after another, as there may be too many of them for recursive calls.
    #[inline]
    fn drop(&mut self) {
        while let Some(mut n) = self.others.take() {
            self.others = n.next.take();
        }
    }
}
impl Index<usize> for Routes {
    type Output = Rte;
    fn index(&self, i: usize) -> &Rte {
        self.get(i).expect("place of a route is valid")
    }
}
impl IndexMut<usize> for Routes {
    fn index_mut(&mut self, i: usize) -> &mut Rte {
        self.iter_mut().nth(i).expect("place of a route is valid")
    }
}
impl FromIterator<Rte> for Routes {
    fn from_iter<I: IntoIterator<Item = Rte>>(routes: I) -> Routes {
        let mut routes = routes.into_iter();
        let mut list = Routes { first: routes.next(), others: None };
        let mut end = &mut list.others;
        for route in routes {
            end = &mut end.insert(Box::new(Node { route, next: None })).next;
        }
        list
    }
}
impl From<Rte> for Routes {
    fn from(route: Rte) -> Routes {
        Routes { first: Some(route), others: None }
    }
}
impl Clone for Routes {
    fn clone(&self) -> Routes {
        self.iter().cloned().collect()
    }
}
impl std::fmt::Debug for Routes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self).finish()
    }
}

#[derive(Clone)]
pub struct Iter<'a> {
    next: Option<&'a Rte>,
    others: Option<&'a Node>,
}
impl<'a> Iterator for Iter<'a> {
    type Item = &'a Rte;
    #[inline]
    fn next(&mut self) -> Option<&'a Rte> {
        let following = self.others.map(|n| {
            self.others = n.next.as_deref();
            &n.route
        });
        std::mem::replace(&mut self.next, following)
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

    /// Random changes have the same result as those of an array, and nothing leaks.
    #[test]
    fn same_as_array() {
        let (attrs, src) = some_origin();
        let mut state = 1u64;
        let mut random = |below: usize| {
            state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (state >> 33) as usize % below
        };
        let (mut list, mut model) = (Routes::new(), Vec::new());
        for id in 0..20_000 {
            let len = model.len();
            match random(7) {
                0 | 1 if len < 8 => {
                    let i = random(len + 1);
                    list.insert(i, route(&attrs, &src, id));
                    model.insert(i, id);
                }
                2 if len > 0 => {
                    let i = random(len);
                    assert_eq!(list.remove(i).id, model.remove(i));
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
                6 if len < 8 => {
                    let i = list.valid().count();
                    list.insert_behind_valid(route(&attrs, &src, id));
                    model.insert(i, id);
                }
                5 => {
                    list = list.clone();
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
        }
        drop(list);
        assert_eq!((Rc::strong_count(&attrs), Rc::strong_count(&src)), (1, 1));
    }

    #[test]
    fn many_routes() {
        let (attrs, src) = some_origin();
        let list: Routes = (0..200_000).map(|id| route(&attrs, &src, id)).collect();
        let copy = list.clone();
        assert!(copy.iter().map(|r| r.id).eq(0..200_000));
        // Recursive calls would need more stack than a thread has.
        drop((list, copy));
        assert_eq!(Rc::strong_count(&attrs), 1);
    }
}
