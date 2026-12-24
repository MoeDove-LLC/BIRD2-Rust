//! Changes waiting for transmission in a channel.
//!
//! Networks announced with equal attributes share a bucket, so they can be sent in
//! one message; withdrawn networks have a bucket of their own. A network is in one
//! bucket at most: just its last state is sent.
//!
//! Networks are members of doubly linked lists of indices, one per bucket. They are
//! kept in chunks, as a route server fills queues of all its clients at once: there
//! is neither an allocation for each network, nor a copy of all of them when the queue
//! grows. A whole table may wait for a slow neighbor, therefore networks of IPv4 are
//! stored in the smallest possible form.

use bird_core::prelude::{EaList, Ip4, NetAddr, Rta};
use hashbrown::{DefaultHashBuilder, HashTable};
use std::collections::VecDeque;
use std::hash::BuildHasher;
use std::rc::Rc;

/// Index of an item, or [`NIL`].
type Index = u32;
const NIL: Index = !0;

/// Bucket of withdrawn networks.
const WITHDRAW: Index = 0;

/// Form of a network in the queue.
trait Stored: Clone {
    /// Value for items which are not used.
    const NONE: Self;
    fn hash(net: &NetAddr, path_id: u32, hasher: &DefaultHashBuilder) -> u64;
    fn new(net: &NetAddr) -> Self;
    fn is(&self, net: &NetAddr) -> bool;
    fn get(&self) -> NetAddr;
}
impl Stored for NetAddr {
    const NONE: NetAddr = NetAddr::Ip4 { prefix: Ip4::NONE, pxlen: 0 };
    fn hash(net: &NetAddr, path_id: u32, hasher: &DefaultHashBuilder) -> u64 {
        hasher.hash_one((net, path_id))
    }
    fn new(net: &NetAddr) -> NetAddr {
        net.clone()
    }
    fn is(&self, net: &NetAddr) -> bool {
        self == net
    }
    fn get(&self) -> NetAddr {
        self.clone()
    }
}

#[derive(Clone, Copy, PartialEq)]
struct Ip4Net {
    prefix: Ip4,
    pxlen: u8,
}
impl Ip4Net {
    /// Networks of other types do not get to a queue for IPv4.
    fn of(net: &NetAddr) -> Ip4Net {
        match *net {
            NetAddr::Ip4 { prefix, pxlen } => Ip4Net { prefix, pxlen },
            _ => Ip4Net::NONE,
        }
    }
}
impl Stored for Ip4Net {
    const NONE: Ip4Net = Ip4Net { prefix: Ip4::NONE, pxlen: 0 };
    #[inline]
    fn hash(net: &NetAddr, path_id: u32, hasher: &DefaultHashBuilder) -> u64 {
        let n = Ip4Net::of(net);
        hasher.hash_one(u64::from(n.prefix.0) << 8 ^ u64::from(n.pxlen) ^ u64::from(path_id).rotate_left(40))
    }
    #[inline]
    fn new(net: &NetAddr) -> Ip4Net {
        Ip4Net::of(net)
    }
    #[inline]
    fn is(&self, net: &NetAddr) -> bool {
        *self == Ip4Net::of(net)
    }
    #[inline]
    fn get(&self) -> NetAddr {
        NetAddr::ip4(self.prefix, self.pxlen)
    }
}

struct Item<N> {
    net: N,
    path_id: u32,
    /// `NIL` when it was sent already. Such items stay in the index: usually everything
    /// is sent soon and they are forgotten together.
    bucket: Index,
    prev: Index,
    /// Also the next free item.
    next: Index,
}

/// Items which never move, addressed by a number.
struct Items<N>(Vec<Vec<Item<N>>>);
const CHUNK: usize = 256;

/// Memory for that many items is kept in an empty queue.
const KEPT: usize = 32;

impl<N> Items<N> {
    fn clear(&mut self) {
        if self.len() > KEPT {
            self.0 = vec![];
        } else if let Some(c) = self.0.first_mut() {
            c.clear();
        }
    }
    fn len(&self) -> usize {
        self.0.last().map_or(0, |last| (self.0.len() - 1) * CHUNK + last.len())
    }
    fn push(&mut self, p: Item<N>) {
        if self.0.last().is_none_or(|c| c.len() == CHUNK) {
            // The first one grows as needed, usually there are just a few changes.
            let size = if self.0.is_empty() { 1 } else { CHUNK };
            self.0.push(Vec::with_capacity(size));
        }
        if let Some(chunk) = self.0.last_mut() {
            chunk.push(p);
        }
    }
    fn get(&self, i: Index) -> Option<&Item<N>> {
        self.0.get(i as usize / CHUNK)?.get(i as usize % CHUNK)
    }
}
impl<N> std::ops::Index<Index> for Items<N> {
    type Output = Item<N>;
    #[inline]
    fn index(&self, i: Index) -> &Item<N> {
        &self.0[i as usize / CHUNK][i as usize % CHUNK]
    }
}
impl<N> std::ops::IndexMut<Index> for Items<N> {
    #[inline]
    fn index_mut(&mut self, i: Index) -> &mut Item<N> {
        &mut self.0[i as usize / CHUNK][i as usize % CHUNK]
    }
}

/// What a bucket was made from: attributes of a route and a number of all the other
/// things on which the exported attributes depend.
#[derive(Clone)]
pub struct Source {
    pub attrs: Rc<Rta>,
    pub origin: u32,
}
impl Source {
    fn is(&self, o: &Source) -> bool {
        Rc::ptr_eq(&self.attrs, &o.attrs) && self.origin == o.origin
    }
    fn hash(&self, hasher: &DefaultHashBuilder) -> u64 {
        hasher.hash_one(Rc::as_ptr(&self.attrs) as usize as u64 ^ u64::from(self.origin))
    }
}

struct Bucket {
    attrs: EaList,
    /// Hash of the attributes
    hash: u64,
    /// The last one of its sources
    source: Option<Source>,
    first: Index,
    last: Index,
}
impl Bucket {
    fn new(attrs: EaList, hash: u64) -> Bucket {
        Bucket { attrs, hash, source: None, first: NIL, last: NIL }
    }
}

/// Queue of networks in the form `N`.
struct Queue<N> {
    items: Items<N>,
    free_item: Index,
    /// Items by their networks, also those which were sent
    by_net: HashTable<Index>,
    sent: usize,
    /// The first one is for withdrawn networks.
    buckets: Vec<Bucket>,
    free_buckets: Vec<Index>,
    by_attrs: HashTable<Index>,
    /// Buckets by their sources
    by_source: HashTable<Index>,
    queue: VecDeque<Index>,
    hasher: DefaultHashBuilder,
}

/// A bucket with some networks.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Next {
    Withdraw,
    Announce,
}

impl<N: Stored> Queue<N> {
    fn new() -> Queue<N> {
        Queue {
            items: Items(vec![]),
            free_item: NIL,
            by_net: HashTable::new(),
            sent: 0,
            buckets: vec![Bucket::new(EaList::new(), 0)],
            free_buckets: vec![],
            by_attrs: HashTable::new(),
            by_source: HashTable::new(),
            queue: VecDeque::new(),
            hasher: DefaultHashBuilder::default(),
        }
    }

    fn put(&mut self, net: &NetAddr, path_id: u32, bucket: Index) {
        let hash = N::hash(net, path_id, &self.hasher);
        let (items, hasher) = (&self.items, &self.hasher);
        let is_same = |i: &Index| items[*i].path_id == path_id && items[*i].net.is(net);
        let i = match self.by_net.find(hash, is_same).copied() {
            Some(i) if self.items[i].bucket == NIL => {
                self.sent -= 1;
                i
            }
            Some(i) => {
                self.unlink(i);
                i
            }
            None => {
                let i = if self.free_item == NIL { items.len() as Index } else { self.free_item };
                let hash_of = |i: &Index| N::hash(&items[*i].net.get(), items[*i].path_id, hasher);
                self.by_net.insert_unique(hash, i, hash_of);
                let p = Item { net: N::new(net), path_id, bucket, prev: NIL, next: NIL };
                if i == self.free_item {
                    self.free_item = std::mem::replace(&mut self.items[i], p).next;
                } else {
                    self.items.push(p);
                }
                i
            }
        };
        self.link(i, bucket);
    }

    /// Bucket for the attributes, a new one if there is none.
    fn bucket(&mut self, attrs: EaList, source: Option<Source>) -> Index {
        let hash = self.hasher.hash_one(&attrs);
        let buckets = &self.buckets;
        let is_same = |b: &Bucket| b.hash == hash && b.attrs == attrs;
        let i = match self.by_attrs.find(hash, |&i| is_same(&buckets[i as usize])) {
            Some(i) => *i,
            None => self.add_bucket(Bucket::new(attrs, hash)),
        };
        if let Some(s) = source {
            self.forget_source(i);
            let (buckets, hasher) = (&self.buckets, &self.hasher);
            let hash_of = |i: &Index| buckets[*i as usize].source.as_ref().map_or(0, |s| s.hash(hasher));
            self.by_source.insert_unique(s.hash(hasher), i, hash_of);
            self.buckets[i as usize].source = Some(s);
        }
        i
    }
    fn add_bucket(&mut self, b: Bucket) -> Index {
        let hash = b.hash;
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
    fn find_source(&self, s: &Source) -> Option<Index> {
        let is_same = |i: &Index| self.buckets[*i as usize].source.as_ref().is_some_and(|x| x.is(s));
        self.by_source.find(s.hash(&self.hasher), is_same).copied()
    }
    fn forget_source(&mut self, i: Index) {
        let Some(s) = self.buckets[i as usize].source.take() else { return };
        if let Ok(e) = self.by_source.find_entry(s.hash(&self.hasher), |&x| x == i) {
            e.remove();
        }
    }

    fn link(&mut self, i: Index, bucket: Index) {
        let b = &mut self.buckets[bucket as usize];
        let last = std::mem::replace(&mut b.last, i);
        match last {
            NIL => b.first = i,
            _ => self.items[last].next = i,
        }
        let p = &mut self.items[i];
        (p.bucket, p.prev, p.next) = (bucket, last, NIL);
    }
    fn unlink(&mut self, i: Index) {
        let Item { bucket, prev, next, .. } = self.items[i];
        let b = &mut self.buckets[bucket as usize];
        match prev {
            NIL => b.first = next,
            _ => self.items[prev].next = next,
        }
        match next {
            NIL => b.last = prev,
            _ => self.items[next].prev = prev,
        }
    }
    fn len(&self) -> usize {
        self.by_net.len() - self.sent
    }
    /// The network was sent.
    fn remove(&mut self, i: Index) {
        /// So many of them are not worth to be looked for.
        const FEW: usize = 1024;
        self.unlink(i);
        self.items[i].bucket = NIL;
        self.sent += 1;
        if self.len() == 0 {
            self.forget_all();
        } else if self.sent >= self.len().max(FEW) {
            self.forget_sent();
        }
    }
    /// Return memory needed during the initial transfer.
    fn forget_all(&mut self) {
        if self.items.len() > KEPT {
            self.by_net = HashTable::new();
        }
        self.by_net.clear();
        self.items.clear();
        (self.free_item, self.sent) = (NIL, 0);
    }
    /// The queue is never empty, so make items of sent networks free.
    fn forget_sent(&mut self) {
        let (items, free) = (&mut self.items, &mut self.free_item);
        self.by_net.retain(|i| {
            let p = &mut items[*i];
            if p.bucket != NIL {
                return true;
            }
            // Shared data of the network are not needed anymore.
            p.net = N::NONE;
            p.next = std::mem::replace(free, *i);
            false
        });
        self.sent = 0;
    }

    fn select(&mut self) -> Option<Next> {
        if self.buckets[WITHDRAW as usize].first != NIL {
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
        self.forget_source(i);
        if let Ok(e) = self.by_attrs.find_entry(self.buckets[i as usize].hash, |&x| x == i) {
            e.remove();
        }
        self.buckets[i as usize].attrs = EaList::new();
        self.free_buckets.push(i);
    }
    fn index(&self, which: Next) -> Index {
        match which {
            Next::Withdraw => WITHDRAW,
            Next::Announce => self.queue.front().copied().unwrap_or(WITHDRAW),
        }
    }
    fn first(&self, which: Next) -> Index {
        self.buckets[self.index(which) as usize].first
    }
}

/// All waiting changes of a channel.
pub struct TxQueue(Kind);
enum Kind {
    Ip4(Queue<Ip4Net>),
    Other(Queue<NetAddr>),
}
/// Do the same for a queue of both kinds.
macro_rules! with {
    ($self:expr, $q:ident => $do:expr) => {
        match &$self.0 {
            Kind::Ip4($q) => $do,
            Kind::Other($q) => $do,
        }
    };
    (mut $self:expr, $q:ident => $do:expr) => {
        match &mut $self.0 {
            Kind::Ip4($q) => $do,
            Kind::Other($q) => $do,
        }
    };
}
/// Identifier of a bucket which exists.
#[derive(Clone, Copy)]
pub struct BucketId(Index);

impl TxQueue {
    pub fn new(is_ip4: bool) -> TxQueue {
        TxQueue(if is_ip4 { Kind::Ip4(Queue::new()) } else { Kind::Other(Queue::new()) })
    }
    /// Forget everything.
    pub fn clear(&mut self) {
        *self = TxQueue::new(matches!(self.0, Kind::Ip4(_)));
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Number of waiting networks.
    pub fn len(&self) -> usize {
        with!(self, q => q.len())
    }
    pub fn has_withdraws(&self) -> bool {
        with!(self, q => q.first(Next::Withdraw) != NIL)
    }

    /// Set what is to be sent about a network: the attributes, or `None` for its
    /// withdrawal. It is added behind others in its bucket, and a new bucket behind
    /// others.
    pub fn set(&mut self, net: &NetAddr, path_id: u32, attrs: Option<EaList>) {
        let bucket = attrs.map_or(BucketId(WITHDRAW), |a| self.bucket(a, None));
        self.announce(net, path_id, bucket)
    }
    /// Bucket for networks with the given attributes. The source may be used to find
    /// it again.
    pub fn bucket(&mut self, attrs: EaList, source: Option<Source>) -> BucketId {
        BucketId(with!(mut self, q => q.bucket(attrs, source)))
    }
    /// Bucket made from the same source, which is much faster than to make its
    /// attributes again.
    pub fn find_source(&self, s: &Source) -> Option<BucketId> {
        with!(self, q => q.find_source(s)).map(BucketId)
    }
    /// Like [`TxQueue::set`]. The bucket must be a result of the functions above from
    /// the time after the last [`TxQueue::select`].
    pub fn announce(&mut self, net: &NetAddr, path_id: u32, bucket: BucketId) {
        with!(mut self, q => q.put(net, path_id, bucket.0))
    }

    /// Which bucket is the next one to be sent? Withdraws are the first.
    pub fn select(&mut self) -> Option<Next> {
        with!(mut self, q => q.select())
    }
    /// Take attributes of a bucket returned by [`TxQueue::select`]. They have to be
    /// returned by [`TxQueue::return_attrs`] before anything is announced.
    pub fn take_attrs(&mut self, which: Next) -> EaList {
        with!(mut self, q => {
            let i = q.index(which) as usize;
            std::mem::take(&mut q.buckets[i].attrs)
        })
    }
    pub fn return_attrs(&mut self, which: Next, attrs: EaList) {
        with!(mut self, q => {
            let i = q.index(which) as usize;
            q.buckets[i].attrs = attrs;
        })
    }
    /// The first network in a bucket and its path identifier.
    pub fn peek(&self, which: Next) -> Option<(NetAddr, u32)> {
        with!(self, q => q.items.get(q.first(which)).map(|p| (p.net.get(), p.path_id)))
    }
    /// Remove the first network from a bucket.
    pub fn pop(&mut self, which: Next) {
        with!(mut self, q => match q.first(which) {
            NIL => {}
            i => q.remove(i),
        })
    }
    /// Give a chance to another bucket of announced networks, when this one still has
    /// some (`bgp_defer_bucket`).
    pub fn defer(&mut self) {
        with!(mut self, q => q.queue.rotate_left(1.min(q.queue.len())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attrs::{bgp_ea, set_int, BA_MULTI_EXIT_DISC};
    use bird_core::attrs::{Rtd, Rts};
    use bird_core::lib::{Ip6, Scope};
    use std::collections::HashMap;

    fn net(n: u32) -> NetAddr {
        NetAddr::ip4(Ip4(n << 8), 24)
    }
    fn net6(n: u32) -> NetAddr {
        NetAddr::ip6(Ip6::from_u128((0x2001 << 112) | u128::from(n) << 80), 48)
    }
    fn number(n: &NetAddr) -> u32 {
        match n {
            NetAddr::Ip6 { prefix, .. } => (prefix.to_u128() >> 80) as u32,
            n => n.prefix().to_ip4().0 >> 8,
        }
    }
    fn med(v: u32) -> EaList {
        let mut l = EaList::new();
        set_int(&mut l, BA_MULTI_EXIT_DISC, 0, v);
        l
    }
    fn med_of(l: &EaList) -> Option<u32> {
        l.find(bgp_ea(BA_MULTI_EXIT_DISC)).map(|a| a.val.int())
    }
    fn pop(b: &mut TxQueue) -> Option<(Option<u32>, NetAddr, u32)> {
        let which = b.select()?;
        let (n, id) = b.peek(which).unwrap();
        let attrs = b.take_attrs(which);
        let med = med_of(&attrs);
        assert_eq!(med.is_some(), which == Next::Announce);
        b.return_attrs(which, attrs);
        b.pop(which);
        Some((med, n, id))
    }
    fn drain(b: &mut TxQueue) -> Vec<(Option<u32>, NetAddr, u32)> {
        std::iter::from_fn(|| pop(b)).collect()
    }

    #[test]
    fn order_and_moves() {
        for net in [net, net6] {
            let mut b = TxQueue::new(net(0).net_type() == bird_core::lib::NetType::Ip4);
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
            let expected =
                [(None, 4, 0), (None, 2, 0), (Some(1), 1, 0), (Some(1), 3, 0), (Some(2), 1, 7)];
            assert_eq!(drain(&mut b), expected.map(|(m, n, id)| (m, net(n), id)));
            assert!(b.is_empty());
            with!(b, q => {
                assert!(q.by_attrs.is_empty() && q.by_net.is_empty() && q.items.len() == 0);
                assert_eq!(q.free_buckets.len(), 2);
            });
        }
    }

    #[test]
    fn small_items() {
        assert_eq!((size_of::<Item<Ip4Net>>(), size_of::<Item<NetAddr>>()), (24, 48));
    }

    #[test]
    fn deferred_bucket() {
        let mut b = TxQueue::new(true);
        for i in 0..4 {
            b.set(&net(i), 0, Some(med(i % 2)));
        }
        b.select();
        b.pop(Next::Announce);
        b.defer();
        let nets: Vec<_> = drain(&mut b).into_iter().map(|x| x.1).collect();
        assert_eq!(nets, [net(1), net(3), net(2)]);
    }

    fn source(pref: u16, origin: u32) -> Source {
        let mut attrs = Rta::new(Rts::Bgp, Scope::Universe, Rtd::Unicast);
        attrs.pref = pref;
        Source { attrs: Rc::new(attrs), origin }
    }

    /// A bucket is known by its last source as long as it has some networks.
    #[test]
    fn sources() {
        let mut b = TxQueue::new(true);
        let (x, y) = (source(1, 0), source(1, 0));
        let other_origin = Source { origin: 1, ..x.clone() };
        let first = b.bucket(med(1), Some(x.clone()));
        b.announce(&net(1), 0, first);
        assert!(b.find_source(&x).is_some());
        assert!(b.find_source(&y).is_none() && b.find_source(&other_origin).is_none());
        let same = b.bucket(med(1), Some(y.clone()));
        assert_eq!(same.0, first.0);
        assert!(b.find_source(&x).is_none() && b.find_source(&y).is_some());
        // Without a source, the last one stays.
        b.bucket(med(1), None);
        assert!(b.find_source(&y).is_some());
        assert_eq!(drain(&mut b).len(), 1);
        assert!(b.find_source(&y).is_none());
        let weak = Rc::downgrade(&y.attrs);
        drop(y);
        assert_eq!(weak.strong_count(), 0, "attributes are not kept");
    }

    /// Random changes against a simple model.
    #[test]
    fn model() {
        compare_with_model(net, 40, 30_000);
        compare_with_model(net, 1500, 30_000);
        compare_with_model(net6, 1500, 30_000);
        // Many networks are sent while others wait.
        compare_with_model(net, 60_000, 200_000);
    }

    /// A queue which is never empty does not grow.
    #[test]
    fn sent_networks_are_forgotten() {
        let mut b = TxQueue::new(true);
        (0..100).for_each(|i| b.set(&net(i), 0, Some(med(1))));
        for i in 100..50_000 {
            b.set(&net(i), 0, Some(med(1)));
            assert_eq!(pop(&mut b), Some((Some(1), net(i - 100), 0)));
            // The same network again
            b.set(&net(i - 100), 0, Some(med(1)));
            b.set(&net(i - 100), 0, None);
            assert_eq!(pop(&mut b), Some((None, net(i - 100), 0)));
        }
        assert_eq!(b.len(), 100);
        with!(b, q => assert!(q.items.len() < 2500 && q.by_net.len() < 2500, "{}", q.items.len()));
        assert_eq!(drain(&mut b).len(), 100);
        with!(b, q => assert!(q.items.0.is_empty() && q.by_net.capacity() == 0));
    }
    fn compare_with_model(net: fn(u32) -> NetAddr, networks: u32, changes: usize) {
        let mut b = TxQueue::new(net(0).net_type() == bird_core::lib::NetType::Ip4);
        let mut model: HashMap<(u32, u32), Option<u32>> = HashMap::new();
        let mut seed = 1u32;
        let mut random = |n: u32| {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
            (seed >> 16) % n
        };
        // Two sources give the same attributes.
        let sources: Vec<_> = (0..12).map(|i| source(i, 0)).collect();
        let mut last = [None; 6];
        for _ in 0..changes {
            let key = (random(networks), random(2));
            match random(7) {
                0 => {
                    if let Some((value, n, id)) = pop(&mut b) {
                        assert_eq!(model.remove(&(number(&n), id)), Some(value));
                        assert!(value.is_none() || !model.values().any(|v| v.is_none()));
                    }
                }
                1 => {
                    b.set(&net(key.0), key.1, None);
                    model.insert(key, None);
                }
                2 if b.select() == Some(Next::Announce) => b.defer(),
                3 | 4 => {
                    let i = random(12);
                    let value = i % 6;
                    let found = b.find_source(&sources[i as usize]);
                    if let Some(bucket) = found {
                        b.announce(&net(key.0), key.1, bucket);
                        model.insert(key, Some(value));
                    }
                    let is_last = last[value as usize] == Some(i);
                    assert!(is_last || found.is_none());
                    // It is found, unless all networks with these attributes were sent.
                    assert!(found.is_some() || !is_last || !model.values().any(|v| *v == Some(value)));
                }
                _ => {
                    let i = random(12);
                    let bucket = b.bucket(med(i % 6), Some(sources[i as usize].clone()));
                    last[i as usize % 6] = Some(i);
                    b.announce(&net(key.0), key.1, bucket);
                    model.insert(key, Some(i % 6));
                }
            }
            assert_eq!(b.len(), model.len());
        }
        let mut left: Vec<_> = drain(&mut b).into_iter().map(|(m, n, id)| (number(&n), id, m)).collect();
        left.sort();
        let mut expected: Vec<_> = model.into_iter().map(|(k, v)| (k.0, k.1, v)).collect();
        expected.sort();
        assert_eq!(left, expected);
    }
}
