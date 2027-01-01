//! Changes waiting for transmission in a channel.
//!
//! Networks announced with equal attributes share a bucket, so they can be sent in
//! one message; withdrawn networks have a bucket of their own. A network is in one
//! bucket at most: just its last state is sent.
//!
//! Networks are members of linked lists of indices, one per bucket. They are kept in
//! chunks, as a route server fills queues of all its clients at once: there is neither
//! an allocation for each network, nor a copy of all of them when the queue grows. A
//! whole table may wait for a slow neighbor, therefore networks of IPv4 are stored in
//! the smallest possible form.
//!
//! Items are only added at the end. One which was sent, or replaced by a new state of its
//! network, is just marked as done; such items are forgotten together. Usually everything
//! is sent soon.

use bird_core::prelude::{EaList, Ip4, NetAddr, Rta, RteSrc};
use hashbrown::{DefaultHashBuilder, HashMap, HashTable};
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
    /// `NIL` when it is done.
    bucket: Index,
    /// The next one in the bucket
    next: Index,
    /// An older one with the same hash
    chain: Index,
}

/// Items addressed by a number.
struct Items<N> {
    chunks: Vec<Vec<Item<N>>>,
    len: usize,
}
const CHUNK: usize = 256;

impl<N> Items<N> {
    const fn new() -> Items<N> {
        Items { chunks: vec![], len: 0 }
    }
    #[inline]
    fn push(&mut self, p: Item<N>) {
        self.len += 1;
        match self.chunks.last_mut() {
            Some(chunk) if chunk.len() < CHUNK => chunk.push(p),
            // The first one grows as needed, usually there are just a few changes.
            None => self.chunks.push(vec![p]),
            _ => {
                let mut chunk = Vec::with_capacity(CHUNK);
                chunk.push(p);
                self.chunks.push(chunk);
            }
        }
    }
}
impl<N> Items<N> {
    /// Nothing for [`NIL`].
    fn get(&self, i: Index) -> Option<&Item<N>> {
        self.chunks.get(i as usize / CHUNK)?.get(i as usize % CHUNK)
    }
}
impl<N> std::ops::Index<Index> for Items<N> {
    type Output = Item<N>;
    #[inline]
    fn index(&self, i: Index) -> &Item<N> {
        &self.chunks[i as usize / CHUNK][i as usize % CHUNK]
    }
}
impl<N> std::ops::IndexMut<Index> for Items<N> {
    #[inline]
    fn index_mut(&mut self, i: Index) -> &mut Item<N> {
        &mut self.chunks[i as usize / CHUNK][i as usize % CHUNK]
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
    /// Number of waiting networks. The list may have items which are done, too.
    waiting: usize,
    first: Index,
    last: Index,
}
impl Bucket {
    fn new(attrs: EaList, hash: u64) -> Bucket {
        Bucket { attrs, hash, source: None, waiting: 0, first: NIL, last: NIL }
    }
}

/// A queued ADD-PATH change may outlive the route. Keep its global ID
/// allocated until the last network using it leaves this queue. A raw ID
/// supplied by the caller has no route source of its own.
#[derive(Default)]
struct PendingPath {
    source: Option<Rc<RteSrc>>,
    waiting: u32,
}

/// Queue of networks in the form `N`.
struct Queue<N> {
    items: Items<N>,
    paths: HashMap<u32, PendingPath>,
    /// Number of waiting networks
    waiting: usize,
    /// The newest items by hashes of their networks. The length is a power of two, or zero.
    by_net: Vec<Index>,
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
            items: Items::new(),
            paths: HashMap::new(),
            waiting: 0,
            by_net: vec![],
            buckets: vec![Bucket::new(EaList::new(), 0)],
            free_buckets: vec![],
            by_attrs: HashTable::new(),
            by_source: HashTable::new(),
            queue: VecDeque::new(),
            hasher: DefaultHashBuilder::default(),
        }
    }

    fn put(&mut self, net: &NetAddr, path_id: u32, bucket: Index, source: Option<&Rc<RteSrc>>) {
        if self.items.len >= self.by_net.len() {
            self.make_space(bucket);
        }
        let place = N::hash(net, path_id, &self.hasher) as usize & (self.by_net.len() - 1);
        let newest = &mut self.by_net[place];
        let mut i = *newest;
        let mut replaced = false;
        while i != NIL {
            let p = &mut self.items[i];
            if p.path_id == path_id && p.net.is(net) {
                let old = std::mem::replace(&mut p.bucket, NIL);
                if old != NIL {
                    self.buckets[old as usize].waiting -= 1;
                    self.waiting -= 1;
                    replaced = true;
                }
                // Older ones are done.
                break;
            }
            i = p.chain;
        }
        if path_id != 0 {
            // Replacing an announcement by a withdrawal during encoding
            // supplies only the ID. Keep the source of the original item.
            let path = self.paths.entry(path_id).or_default();
            if let Some(src) = source {
                path.source.get_or_insert_with(|| src.clone());
            }
            path.waiting += u32::from(!replaced);
        }
        let chain = std::mem::replace(newest, self.items.len as Index);
        self.push(Item { net: N::new(net), path_id, bucket, next: NIL, chain });
    }
    /// Add an item which is in the index already to the list of its bucket.
    #[inline]
    fn push(&mut self, p: Item<N>) {
        let i = self.items.len as Index;
        let b = &mut self.buckets[p.bucket as usize];
        match std::mem::replace(&mut b.last, i) {
            NIL => b.first = i,
            last => self.items[last].next = i,
        }
        b.waiting += 1;
        self.waiting += 1;
        self.items.push(p);
    }
    /// Forget items which are done, or make a larger index when most of them are waiting.
    /// Buckets without networks are forgotten too, except for the one used now: when routes
    /// change while the neighbor does not read, they would keep all old attributes.
    #[cold]
    fn make_space(&mut self, used: Index) {
        /// A few of them stay, as a network may change between the same attributes.
        const MANY_BUCKETS: usize = 64;
        if self.queue.len() > MANY_BUCKETS {
            for i in std::mem::take(&mut self.queue) {
                if self.buckets[i as usize].waiting > 0 || i == used {
                    self.queue.push_back(i);
                } else {
                    self.free_bucket(i);
                }
            }
        }
        if 2 * self.waiting <= self.items.len {
            let mut old = std::mem::replace(&mut self.items, Items::new());
            self.waiting = 0;
            for i in 0..self.buckets.len() {
                let b = &mut self.buckets[i];
                let mut next = std::mem::replace(&mut b.first, NIL);
                (b.last, b.waiting) = (NIL, 0);
                while next != NIL {
                    let p = &mut old[next];
                    next = std::mem::replace(&mut p.next, NIL);
                    if p.bucket != NIL {
                        let net = std::mem::replace(&mut p.net, N::NONE);
                        self.push(Item { net, ..*p });
                    }
                }
            }
        }
        // Work done above for each bucket is spread, too.
        let size = (2 * self.waiting).max(self.buckets.len() / 4).max(4);
        self.by_net = vec![NIL; size.next_power_of_two()];
        let mask = self.by_net.len() - 1;
        let items = self.items.chunks.iter_mut().flatten().enumerate();
        for (i, p) in items.filter(|(_, p)| p.bucket != NIL) {
            let hash = N::hash(&p.net.get(), p.path_id, &self.hasher);
            p.chain = std::mem::replace(&mut self.by_net[hash as usize & mask], i as Index);
        }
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

    /// The first waiting network of a bucket
    fn first(&mut self, bucket: Index) -> Option<&Item<N>> {
        self.send(bucket, |_, _| false);
        self.items.get(self.buckets[bucket as usize].first)
    }
    /// Pass networks of a bucket to `write` and remove them, until it returns false.
    #[inline]
    fn send(&mut self, bucket: Index, mut write: impl FnMut(&NetAddr, u32) -> bool) -> usize {
        let b = &mut self.buckets[bucket as usize];
        let (mut next, mut count) = (b.first, 0);
        while next != NIL {
            let p = &mut self.items[next];
            // Others are done.
            if p.bucket != NIL {
                if !write(&p.net.get(), p.path_id) {
                    break;
                }
                if p.path_id != 0 {
                    let path = self.paths.get_mut(&p.path_id).unwrap();
                    path.waiting -= 1;
                    if path.waiting == 0 {
                        self.paths.remove(&p.path_id);
                    }
                }
                p.bucket = NIL;
                count += 1;
            }
            next = p.next;
        }
        b.first = next;
        if next == NIL {
            b.last = NIL;
        }
        b.waiting -= count;
        self.waiting -= count;
        count
    }
    /// Nothing waits, so return memory needed during a large transfer.
    fn reset(&mut self) {
        /// Memory for that many items is kept.
        const KEPT: usize = 32;
        if self.items.len > KEPT || self.paths.capacity() > KEPT {
            *self = Queue::new();
        } else if let Some(chunk) = self.items.chunks.first_mut() {
            chunk.clear();
            self.items.len = 0;
            self.by_net.fill(NIL);
            let b = &mut self.buckets[WITHDRAW as usize];
            (b.first, b.last) = (NIL, NIL);
        }
    }

    fn select(&mut self) -> Option<Next> {
        if self.buckets[WITHDRAW as usize].waiting > 0 {
            return Some(Next::Withdraw);
        }
        // Networks may have left a bucket for another one.
        while let Some(&i) = self.queue.front() {
            if self.buckets[i as usize].waiting > 0 {
                return Some(Next::Announce);
            }
            self.queue.pop_front();
            self.free_bucket(i);
        }
        self.reset();
        None
    }
    fn free_bucket(&mut self, i: Index) {
        self.forget_source(i);
        if let Ok(e) = self.by_attrs.find_entry(self.buckets[i as usize].hash, |&x| x == i) {
            e.remove();
        }
        self.buckets[i as usize] = Bucket::new(EaList::new(), 0);
        self.free_buckets.push(i);
    }
    fn index(&self, which: Next) -> Index {
        match which {
            Next::Withdraw => WITHDRAW,
            Next::Announce => self.queue.front().copied().unwrap_or(WITHDRAW),
        }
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
        with!(self, q => q.waiting)
    }
    pub fn has_withdraws(&self) -> bool {
        with!(self, q => q.buckets[WITHDRAW as usize].waiting > 0)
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
    pub fn attrs_of(&self, bucket: BucketId) -> &EaList {
        with!(self, q => &q.buckets[bucket.0 as usize].attrs)
    }
    /// Like [`TxQueue::set`]. The bucket must be a result of the last call of the
    /// functions above, as empty ones are forgotten.
    pub fn announce(&mut self, net: &NetAddr, path_id: u32, bucket: BucketId) {
        with!(mut self, q => q.put(net, path_id, bucket.0, None))
    }

    /// Queue an announcement or withdrawal, using the source for ADD-PATH.
    pub(crate) fn export(&mut self, net: &NetAddr, path: Option<&Rc<RteSrc>>, bucket: Option<BucketId>) {
        let id = path.map_or(0, |src| src.global_id);
        let bucket = bucket.map_or(WITHDRAW, |b| b.0);
        with!(mut self, q => q.put(net, id, bucket, path))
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
    pub fn peek(&mut self, which: Next) -> Option<(NetAddr, u32)> {
        with!(mut self, q => q.first(q.index(which)).map(|p| (p.net.get(), p.path_id)))
    }
    /// Pass networks of a bucket with their path identifiers to `write`, until it returns
    /// false. All before that one are removed; returns their number.
    pub fn send(&mut self, which: Next, write: impl FnMut(&NetAddr, u32) -> bool) -> usize {
        with!(mut self, q => q.send(q.index(which), write))
    }
    /// Remove the first network from a bucket.
    pub fn pop(&mut self, which: Next) {
        let mut is_first = true;
        self.send(which, |_, _| std::mem::take(&mut is_first));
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
                assert!(q.by_attrs.is_empty() && q.items.len == 0 && q.by_net.iter().all(|i| *i == NIL));
                assert_eq!((q.free_buckets.len(), q.buckets.len()), (2, 3));
            });
        }
    }

    #[test]
    fn path_id_on_two_queues() {
        use bird_testkit::{Lab, DUMMY};
        let mut lab = Lab::new(&[&DUMMY]);
        lab.configure("protocol dummy d {}");
        let pid = lab.proto("d").id;
        let src = lab.core.rt_get_source(pid, 7);
        let id = src.global_id;
        let (mut fast, mut slow) = (TxQueue::new(true), TxQueue::new(false));

        // The sender can still turn a queued announcement into a withdrawal.
        slow.export(&net6(2), Some(&src), None);
        let bucket = slow.bucket(med(1), None);
        slow.export(&net6(1), Some(&src), Some(bucket));
        slow.set(&net6(1), id, None);

        // Replacing the same withdrawal repeatedly may compact the queue.
        for value in 1..=16 {
            fast.export(&net(1), Some(&src), None);
            let bucket = fast.bucket(med(value), None);
            fast.export(&net(1), Some(&src), Some(bucket));
        }
        drop(src);
        assert_eq!(pop(&mut fast), Some((Some(16), net(1), id)));
        assert_eq!(slow.send(Next::Withdraw, |n, _| *n == net6(2)), 1);
        assert_eq!(slow.peek(Next::Withdraw), Some((net6(1), id)));
        lab.core.rt_prune_sources();
        assert!(lab.core.rt_find_source(pid, 7).is_some());
        slow.clear();
        lab.core.rt_prune_sources();
        assert!(lab.core.rt_find_source(pid, 7).is_none());
    }

    #[test]
    fn small_items() {
        assert_eq!((size_of::<Item<Ip4Net>>(), size_of::<Item<NetAddr>>()), (24, 40));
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
        with!(b, q => assert!(q.items.len <= 256 && q.by_net.len() <= 256, "{}", q.items.len));
        // Changes while the neighbor does not receive anything
        for i in 0..10_000 {
            b.set(&net(i % 7), 0, Some(med(i % 3)));
        }
        with!(b, q => assert!(q.items.len <= 256));
        assert_eq!(drain(&mut b).len(), 107);
        with!(b, q => assert!(q.items.chunks.is_empty() && q.by_net.is_empty() && q.buckets.len() == 1));
    }
    /// Attributes which are not going to be sent are not kept while the neighbor does not
    /// receive anything.
    #[test]
    fn replaced_attributes_are_forgotten() {
        let mut b = TxQueue::new(true);
        let mut old = vec![];
        for i in 0..20_000 {
            let s = source(1, i);
            old.push(Rc::downgrade(&s.attrs));
            let bucket = b.bucket(med(i), Some(s));
            b.announce(&net(i % 10), 0, bucket);
            assert!(old.iter().rev().take(10).all(|a| a.strong_count() == 1));
            old.retain(|a| a.strong_count() > 0);
            assert!(old.len() <= 100, "{}", old.len());
        }
        with!(b, q => assert!(q.buckets.len() <= 101 && q.queue.len() <= 100 && q.by_attrs.len() <= 100));
        let left: Vec<_> = drain(&mut b).into_iter().map(|(med, n, _)| (med.unwrap(), number(&n))).collect();
        assert!(left.into_iter().eq((19_990..20_000).map(|i| (i, i % 10))));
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
