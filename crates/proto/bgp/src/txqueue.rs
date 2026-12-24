//! Changes waiting for transmission in a channel.
//!
//! Networks announced with equal attributes share a bucket, so they can be sent in
//! one message; withdrawn networks have a bucket of their own. A network is in one
//! bucket at most: just its last state is sent.
//!
//! Networks are members of doubly linked lists of indices, one per bucket. They are
//! kept in chunks, as a route server fills queues of all its clients at once: there
//! is neither an allocation for each network, nor a copy of all of them when the queue
//! grows.

use bird_core::prelude::{EaList, Ip4, NetAddr};
use hashbrown::{DefaultHashBuilder, HashTable};
use std::collections::VecDeque;
use std::hash::BuildHasher;
use std::rc::Rc;

/// Index of an item, or [`NIL`].
type Index = u32;
const NIL: Index = !0;

/// Bucket of withdrawn networks.
const WITHDRAW: Index = 0;

struct Prefix {
    net: NetAddr,
    path_id: u32,
    bucket: Index,
    prev: Index,
    /// Also the next free item.
    next: Index,
}
struct Bucket {
    attrs: Rc<EaList>,
    /// Hash of the attributes
    hash: u64,
    first: Index,
    last: Index,
}
impl Bucket {
    fn new(attrs: EaList, hash: u64) -> Bucket {
        Bucket { attrs: Rc::new(attrs), hash, first: NIL, last: NIL }
    }
}

/// Items which never move, addressed by a number.
#[derive(Default)]
struct Items(Vec<Vec<Prefix>>);
const CHUNK: usize = 256;

impl Items {
    fn len(&self) -> usize {
        self.0.last().map_or(0, |last| (self.0.len() - 1) * CHUNK + last.len())
    }
    fn push(&mut self, p: Prefix) {
        if self.0.last().is_none_or(|c| c.len() == CHUNK) {
            // The first one grows as needed, usually there are just a few changes.
            let size = if self.0.is_empty() { 1 } else { CHUNK };
            self.0.push(Vec::with_capacity(size));
        }
        if let Some(chunk) = self.0.last_mut() {
            chunk.push(p);
        }
    }
    fn get(&self, i: Index) -> Option<&Prefix> {
        self.0.get(i as usize / CHUNK)?.get(i as usize % CHUNK)
    }
}
impl std::ops::Index<Index> for Items {
    type Output = Prefix;
    fn index(&self, i: Index) -> &Prefix {
        &self.0[i as usize / CHUNK][i as usize % CHUNK]
    }
}
impl std::ops::IndexMut<Index> for Items {
    fn index_mut(&mut self, i: Index) -> &mut Prefix {
        &mut self.0[i as usize / CHUNK][i as usize % CHUNK]
    }
}

/// All waiting changes of a channel.
pub struct TxQueue {
    prefixes: Items,
    free_prefix: Index,
    by_net: HashTable<Index>,
    /// The first one is for withdrawn networks.
    buckets: Vec<Bucket>,
    free_buckets: Vec<Index>,
    by_attrs: HashTable<Index>,
    queue: VecDeque<Index>,
    /// Bucket of the network which was announced last, if it still exists.
    last: Index,
    hasher: DefaultHashBuilder,
}

impl Default for TxQueue {
    fn default() -> TxQueue {
        TxQueue {
            prefixes: Items::default(),
            free_prefix: NIL,
            by_net: HashTable::new(),
            buckets: vec![Bucket::new(EaList::new(), 0)],
            free_buckets: vec![],
            by_attrs: HashTable::new(),
            queue: VecDeque::new(),
            last: NIL,
            hasher: DefaultHashBuilder::default(),
        }
    }
}

/// A bucket with some networks.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Next {
    Withdraw,
    Announce,
}

impl TxQueue {
    /// Forget everything.
    pub fn clear(&mut self) {
        *self = TxQueue::default();
    }
    pub fn is_empty(&self) -> bool {
        self.by_net.is_empty()
    }
    /// Number of waiting networks.
    pub fn len(&self) -> usize {
        self.by_net.len()
    }
    pub fn has_withdraws(&self) -> bool {
        self.buckets[WITHDRAW as usize].first != NIL
    }

    /// Set what is to be sent about a network: the attributes, or `None` for its
    /// withdrawal. It is added behind others in its bucket, and a new bucket behind
    /// others.
    pub fn set(&mut self, net: &NetAddr, path_id: u32, attrs: Option<EaList>) {
        let bucket = attrs.map_or(WITHDRAW, |a| {
            self.last = self.find_bucket(a);
            self.last
        });
        self.put(net, path_id, bucket)
    }
    /// Announce a network with the same attributes as the one before it, which is
    /// much faster. Returns false when they are not known any more.
    pub fn set_as_last(&mut self, net: &NetAddr, path_id: u32) -> bool {
        let is_known = self.last != NIL;
        if is_known {
            self.put(net, path_id, self.last);
        }
        is_known
    }
    fn put(&mut self, net: &NetAddr, path_id: u32, bucket: Index) {
        let hash = self.hasher.hash_one((net, path_id));
        let (prefixes, hasher) = (&self.prefixes, &self.hasher);
        let get = |i: Index| &prefixes[i];
        let found = self.by_net.find(hash, |&i| get(i).path_id == path_id && get(i).net == *net);
        let i = match found.copied() {
            Some(i) => {
                self.unlink(i);
                i
            }
            None => {
                let i = if self.free_prefix == NIL { self.prefixes.len() as Index } else { self.free_prefix };
                self.by_net.insert_unique(hash, i, |&i| hasher.hash_one((&get(i).net, get(i).path_id)));
                let p = Prefix { net: net.clone(), path_id, bucket, prev: NIL, next: NIL };
                if i == self.free_prefix {
                    self.free_prefix = std::mem::replace(&mut self.prefixes[i], p).next;
                } else {
                    self.prefixes.push(p);
                }
                i
            }
        };
        self.link(i, bucket);
    }

    fn find_bucket(&mut self, attrs: EaList) -> Index {
        let hash = self.hasher.hash_one(&attrs);
        let buckets = &self.buckets;
        let is_same = |b: &Bucket| b.hash == hash && *b.attrs == attrs;
        if let Some(i) = self.by_attrs.find(hash, |&i| is_same(&buckets[i as usize])) {
            return *i;
        }
        let b = Bucket::new(attrs, hash);
        let i = match self.free_buckets.pop() {
            Some(i) => {
                self.buckets[i as usize] = b;
                i
            }
            None => {
                self.buckets.push(b);
                self.buckets.len() as Index - 1
            }
        };
        let buckets = &self.buckets;
        self.by_attrs.insert_unique(hash, i, |&i| buckets[i as usize].hash);
        self.queue.push_back(i);
        i
    }

    fn link(&mut self, i: Index, bucket: Index) {
        let last = std::mem::replace(&mut self.buckets[bucket as usize].last, i);
        match last {
            NIL => self.buckets[bucket as usize].first = i,
            _ => self.prefixes[last].next = i,
        }
        let p = &mut self.prefixes[i];
        (p.bucket, p.prev, p.next) = (bucket, last, NIL);
    }
    fn unlink(&mut self, i: Index) {
        let Prefix { bucket, prev, next, .. } = self.prefixes[i];
        let b = &mut self.buckets[bucket as usize];
        match prev {
            NIL => b.first = next,
            _ => self.prefixes[prev].next = next,
        }
        let b = &mut self.buckets[bucket as usize];
        match next {
            NIL => b.last = prev,
            _ => self.prefixes[next].prev = prev,
        }
    }
    /// Forget a network, its item may be used again.
    fn remove(&mut self, i: Index) {
        self.unlink(i);
        let p = &mut self.prefixes[i];
        let hash = self.hasher.hash_one((&p.net, p.path_id));
        // Shared data of the network are not needed anymore.
        p.net = NetAddr::ip4(Ip4::NONE, 0);
        p.next = std::mem::replace(&mut self.free_prefix, i);
        if let Ok(e) = self.by_net.find_entry(hash, |&x| x == i) {
            e.remove();
        }
        if self.by_net.is_empty() {
            self.shrink();
        }
    }
    /// Return memory needed during the initial transfer.
    fn shrink(&mut self) {
        self.prefixes = Items::default();
        self.free_prefix = NIL;
        self.by_net = HashTable::new();
    }

    /// Which bucket is the next one to be sent? Withdraws are the first.
    pub fn select(&mut self) -> Option<Next> {
        if self.has_withdraws() {
            return Some(Next::Withdraw);
        }
        // Networks may have left a bucket for another one.
        while let Some(&i) = self.queue.front() {
            if self.buckets[i as usize].first != NIL {
                return Some(Next::Announce);
            }
            self.queue.pop_front();
            self.free_bucket(i);
        }
        None
    }
    fn free_bucket(&mut self, i: Index) {
        if let Ok(e) = self.by_attrs.find_entry(self.buckets[i as usize].hash, |&x| x == i) {
            e.remove();
        }
        self.buckets[i as usize].attrs = self.buckets[WITHDRAW as usize].attrs.clone();
        if self.last == i {
            self.last = NIL;
        }
        self.free_buckets.push(i);
    }
    fn index(&self, which: Next) -> Index {
        match which {
            Next::Withdraw => WITHDRAW,
            Next::Announce => self.queue.front().copied().unwrap_or(WITHDRAW),
        }
    }
    /// Attributes of a bucket returned by [`TxQueue::select`].
    pub fn attrs(&self, which: Next) -> Rc<EaList> {
        self.buckets[self.index(which) as usize].attrs.clone()
    }
    /// The first network in a bucket and its path identifier.
    pub fn peek(&self, which: Next) -> Option<(&NetAddr, u32)> {
        let i = self.buckets[self.index(which) as usize].first;
        self.prefixes.get(i).map(|p| (&p.net, p.path_id))
    }
    /// Remove the first network from a bucket.
    pub fn pop(&mut self, which: Next) {
        let i = self.buckets[self.index(which) as usize].first;
        if i != NIL {
            self.remove(i);
        }
    }
    /// Give a chance to another bucket of announced networks, when this one still has
    /// some (`bgp_defer_bucket`).
    pub fn defer(&mut self) {
        self.queue.rotate_left(1.min(self.queue.len()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attrs::{set_int, BA_MULTI_EXIT_DISC};
    use std::collections::HashMap;

    fn net(n: u32) -> NetAddr {
        NetAddr::ip4(Ip4(n << 8), 24)
    }
    fn med(v: u32) -> EaList {
        let mut l = EaList::new();
        set_int(&mut l, BA_MULTI_EXIT_DISC, 0, v);
        l
    }
    fn drain(b: &mut TxQueue) -> Vec<(Option<EaList>, NetAddr, u32)> {
        let mut out = vec![];
        while let Some(which) = b.select() {
            let (n, id) = b.peek(which).map(|(n, id)| (n.clone(), id)).unwrap();
            out.push(((which == Next::Announce).then(|| (*b.attrs(which)).clone()), n, id));
            b.pop(which);
        }
        out
    }

    #[test]
    fn order_and_moves() {
        let mut b = TxQueue::default();
        assert_eq!(b.select(), None);
        b.set(&net(1), 0, Some(med(1)));
        b.set(&net(2), 0, Some(med(2)));
        b.set(&net(3), 0, Some(med(1)));
        b.set(&net(4), 0, None);
        b.set(&net(1), 7, Some(med(2)));
        // Only the last state counts.
        b.set(&net(3), 0, Some(med(1)));
        b.set(&net(2), 0, None);
        assert_eq!(b.len(), 5);
        assert_eq!(
            drain(&mut b),
            vec![
                (None, net(4), 0),
                (None, net(2), 0),
                (Some(med(1)), net(1), 0),
                (Some(med(1)), net(3), 0),
                (Some(med(2)), net(1), 7),
            ]
        );
        assert!(b.is_empty() && b.by_attrs.is_empty() && b.prefixes.0.is_empty());
        assert_eq!(b.free_buckets.len(), 2);
    }

    #[test]
    fn deferred_bucket() {
        let mut b = TxQueue::default();
        for i in 0..4 {
            b.set(&net(i), 0, Some(med(i % 2)));
        }
        b.select();
        b.pop(Next::Announce);
        b.defer();
        let nets: Vec<_> = drain(&mut b).into_iter().map(|x| x.1).collect();
        assert_eq!(nets, [net(1), net(3), net(2)]);
    }

    /// Random changes against a simple model.
    #[test]
    fn model() {
        compare_with_model(40, 30_000);
        compare_with_model(1500, 30_000);
    }
    fn compare_with_model(networks: u32, changes: usize) {
        let mut b = TxQueue::default();
        let mut model: HashMap<(u32, u32), Option<u32>> = HashMap::new();
        let mut seed = 1u32;
        let mut random = |n: u32| {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
            (seed >> 16) % n
        };
        let mut last = None;
        for _ in 0..changes {
            let key = (random(networks), random(2));
            match random(7) {
                0 => {
                    if let Some(which) = b.select() {
                        let (n, id) = b.peek(which).unwrap();
                        let key = (n.prefix().to_ip4().0 >> 8, id);
                        let value = b
                            .attrs(which)
                            .find(crate::attrs::bgp_ea(BA_MULTI_EXIT_DISC))
                            .map(|a| a.val.int());
                        assert_eq!(model.remove(&key), Some(value));
                        assert!(value.is_none() || !model.values().any(|v| v.is_none()));
                        b.pop(which);
                    }
                }
                1 => {
                    b.set(&net(key.0), key.1, None);
                    model.insert(key, None);
                }
                2 if b.select() == Some(Next::Announce) => b.defer(),
                3 | 4 => {
                    let is_known = b.set_as_last(&net(key.0), key.1);
                    if is_known {
                        model.insert(key, last);
                    }
                    // It is, unless all networks with these attributes were sent.
                    assert!(is_known || last.is_none() || !model.values().any(|v| *v == last));
                }
                _ => {
                    let v = random(6);
                    last = Some(v);
                    b.set(&net(key.0), key.1, Some(med(v)));
                    model.insert(key, Some(v));
                }
            }
            assert_eq!(b.len(), model.len());
        }
        let mut left: Vec<_> =
            drain(&mut b).into_iter().map(|(a, n, id)| (n.prefix().to_ip4().0 >> 8, id, a)).collect();
        left.sort_by_key(|x| (x.0, x.1));
        let mut expected: Vec<_> = model.into_iter().map(|(k, v)| (k.0, k.1, v.map(med))).collect();
        expected.sort_by_key(|x| (x.0, x.1));
        assert_eq!(left, expected);
    }
}
