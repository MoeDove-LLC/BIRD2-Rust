//! Link state database: storage of LSAs (`struct top_graph` and the list `lsal`
//! of the C code). Origination and aging are in [`crate::topology`].

use crate::lsa::{LsaBody, LsaHeader, LsaScope, LsaType, LSA_MAXAGE, LSA_ZEROSEQNO};
use crate::rt::SpfNode;
use bird_core::arena::{BlockArena, Id};
use bird_core::lib::list::CompactVec;
use bird_core::prelude::*;
use hashbrown::{DefaultHashBuilder, HashTable};
use smallvec::SmallVec;
use std::hash::BuildHasher;

/// Identification of an LSA.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct LsaKey {
    /// Area for LSAs of area scope, interface identifier for link scope.
    pub domain: u32,
    pub ty: LsaType,
    pub id: u32,
    pub rt: u32,
}
impl LsaKey {
    #[inline]
    pub fn hash(self, hasher: &DefaultHashBuilder) -> u64 {
        let join = |a: u32, b: u32| (a as u64) << 32 | b as u64;
        hasher.hash_one((join(self.domain, self.ty.0 as u32), join(self.id, self.rt)))
    }
}

/// Neighbors which have not acknowledged an LSA, given by indices of their identifiers. Each of
/// them has two bits, [`WAITING`](Self::WAITING) and [`CHANGE`](Self::CHANGE).
#[derive(Default)]
pub struct NeighborSet {
    /// The first 32 of them, few routers have more.
    low: u64,
    high: CompactVec<u64>,
}
impl NeighborSet {
    const WAITING: u64 = 1;
    /// The content differs from what the neighbor had before.
    const CHANGE: u64 = 2;

    /// The word and the position of the bits there
    fn word(&mut self, i: u32) -> (&mut u64, u32) {
        let at = 2 * (i % 32);
        let Some(i) = (i as usize / 32).checked_sub(1) else { return (&mut self.low, at) };
        while self.high.len() <= i {
            self.high.push(0);
        }
        (&mut self.high[i], at)
    }
    fn bits(&self, i: u32) -> u64 {
        let at = (i as usize / 32).checked_sub(1);
        let word = at.map_or(self.low, |at| self.high.get(at).copied().unwrap_or(0));
        word >> (2 * (i % 32))
    }
    pub fn contains(&self, i: u32) -> bool {
        self.bits(i) & Self::WAITING != 0
    }
    pub fn has_change(&self, i: u32) -> bool {
        self.bits(i) & Self::CHANGE != 0
    }
    /// Returns whether it was not there. A change stays one until it is acknowledged, whatever is sent
    /// after it.
    pub fn insert(&mut self, i: u32, is_change: bool) -> bool {
        let is_new = !self.contains(i);
        let (word, at) = self.word(i);
        *word |= (Self::WAITING | if is_change { Self::CHANGE } else { 0 }) << at;
        is_new
    }
    /// Returns whether it was there.
    pub fn remove(&mut self, i: u32) -> bool {
        let was_there = self.contains(i);
        if was_there {
            let (word, at) = self.word(i);
            *word &= !((Self::WAITING | Self::CHANGE) << at);
        }
        was_there
    }
}

/// How an LSA is maintained (`LSA_M_*`).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum LsaMode {
    /// Originated and flushed explicitly, or received. A change schedules a
    /// calculation of routes.
    #[default]
    Basic,
    /// Originated for an exported route. It has to be originated again in each
    /// feed.
    Export,
    /// Result of the calculation of routes, which has to originate it again.
    RtCalc,
    ExportStale,
    RtCalcStale,
}

/// LSA waiting for origination.
#[derive(Clone, Debug)]
pub struct NextLsa {
    pub body: LsaBody,
    pub opts: u8,
}

/// Entry of the database (`struct top_hash_entry`). Its life cycle is described
/// in `topology.h` of the original:
///
/// - regular: `age < LSA_MAXAGE` and a body,
/// - flushing: `age == LSA_MAXAGE` and a body,
/// - empty: `age == LSA_MAXAGE` and no body; it just remembers the sequence number.
///
/// In all states, `next` may be waiting.
pub struct LsaEntry {
    /// Its age is that of the last check unless it is `LSA_MAXAGE`, see
    /// [`LsaEntry::header`].
    pub lsa: LsaHeader,
    pub ty: LsaType,
    pub domain: u32,
    /// Age at `inst_time`.
    pub init_age: u16,
    /// Empty when there is none.
    pub body: LsaBody,
    pub next: Option<Box<NextLsa>>,
    /// Time of installation, zero for a new entry.
    pub inst_time: Btime,
    /// When the dispatcher has to look at the entry: zero after any change, then the
    /// time when its age matters.
    check_at: Btime,
    /// Neighbors which have not acknowledged the LSA yet.
    pub waiting: NeighborSet,
    /// Number of waiting neighbors and flood queues with this entry. The body is not
    /// removed until it is zero.
    pub ret_count: u32,
    /// Time when it was sent as a response to an older one, zero if never.
    pub answered: Btime,
    /// Own LSA received during a graceful restart, removed unless originated again.
    pub gr_dirty: bool,
    pub mode: LsaMode,
    /// Where the first network of the LSA was in the routing table, `NO_SLOT` when that is
    /// not known. It has to be verified.
    pub route_slot: u32,
    /// Result of the calculation of routes: the router or network is reachable.
    /// External LSAs are marked when their boundary router was.
    pub is_reachable: bool,
    /// State of the calculation for router-LSAs and network-LSAs.
    pub node: Option<Box<SpfNode>>,
}
pub type LsaId = Id<LsaEntry>;
pub const NO_SLOT: u32 = u32::MAX;

impl LsaEntry {
    pub fn key(&self) -> LsaKey {
        LsaKey { domain: self.domain, ty: self.ty, id: self.lsa.id, rt: self.lsa.rt }
    }
    pub fn is_max_age(&self) -> bool {
        self.lsa.age == LSA_MAXAGE
    }
    pub fn has_body(&self) -> bool {
        !self.body.is_empty()
    }
    /// The header with the current age.
    pub fn header(&self, now: Btime) -> LsaHeader {
        let age = if self.is_max_age() { LSA_MAXAGE } else { self.age_at(now) };
        LsaHeader { age, ..self.lsa }
    }
    /// Real age, regardless of flushing.
    pub fn age_at(&self, now: Btime) -> u16 {
        let time = now - self.inst_time;
        // Most LSAs being flooded are new, so a division is not needed.
        let seconds = if time < Btime::secs(1) { 0 } else { time.to_s() };
        let age = self.init_age as i64 + seconds;
        age.clamp(0, LSA_MAXAGE as i64) as u16
    }
    /// One of the reasons counted in `ret_count` is over.
    pub fn release(&mut self) {
        self.ret_count = self.ret_count.saturating_sub(1);
    }
    /// Time when the age will have the given value.
    pub fn time_of_age(&self, age: u16) -> Btime {
        self.inst_time + Btime::secs(age as i64 - self.init_age as i64)
    }
    pub fn body(&self) -> &[u8] {
        &self.body
    }
    /// Distance of a router or a network.
    pub fn dist(&self) -> u32 {
        self.node.as_ref().map_or(0, |n| n.dist)
    }
}

/// Position in the database, for walks which survive its changes. An LSA which was
/// there all the time is visited exactly once.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct LsdbCursor(u32);
impl LsdbCursor {
    /// Was the LSA visited, if it was there?
    pub fn is_behind(self, id: LsaId) -> bool {
        id.index() < self.0
    }
}

/// Continuous part of the database, so that a few LSAs are found without looking at all of
/// them.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct LsdbSpan {
    start: u32,
    /// Behind the last one
    end: u32,
}
impl LsdbSpan {
    pub fn extend(&mut self, id: LsaId) {
        let new = LsdbSpan { start: id.index(), end: id.index() + 1 };
        *self = match *self {
            LsdbSpan { end: 0, .. } => new,
            old => LsdbSpan { start: old.start.min(new.start), end: old.end.max(new.end) },
        };
    }
    /// Beginning of a walk by [`Lsdb::next_in`]
    pub fn cursor(self) -> LsdbCursor {
        LsdbCursor(self.start)
    }
}

pub struct Lsdb {
    ospf2: bool,
    entries: BlockArena<LsaEntry>,
    index: HashTable<LsaId>,
    hasher: DefaultHashBuilder,
    /// No entry has to be looked at before this time.
    next_check: Btime,
    /// Number of router-LSAs in OSPFv3 with other identifiers than zero. Routers usually do
    /// not divide their links to more LSAs, so there are none.
    fragments: usize,
}

impl Lsdb {
    pub fn new(ospf2: bool) -> Lsdb {
        Lsdb {
            ospf2,
            entries: BlockArena::default(),
            index: HashTable::new(),
            hasher: DefaultHashBuilder::default(),
            next_check: Btime::ZERO,
            fragments: 0,
        }
    }
    /// Does some router in OSPFv3 divide its router-LSA?
    pub fn has_fragments(&self) -> bool {
        self.fragments > 0
    }
    fn is_fragment(&self, k: LsaKey) -> bool {
        !self.ospf2 && k.ty == LsaType::RT && k.id != 0
    }
    /// LSAs which have to be found without knowing the whole key have the same hash
    /// and this part of the key: router-LSAs of a router in OSPFv3 and network-LSAs
    /// with the same address in OSPFv2.
    fn bucket(&self, mut k: LsaKey) -> LsaKey {
        if self.ospf2 && k.ty == LsaType::NET {
            k.rt = 0;
        }
        if !self.ospf2 && k.ty == LsaType::RT {
            k.id = 0;
        }
        k
    }
    fn hash(&self, k: LsaKey) -> u64 {
        self.bucket(k).hash(&self.hasher)
    }
    fn in_bucket(&self, k: LsaKey) -> impl Iterator<Item = LsaId> + '_ {
        let bucket = self.bucket(k);
        let ids = self.index.iter_hash(self.hash(k)).copied();
        ids.filter(move |id| self.bucket(self[*id].key()) == bucket)
    }

    /// Number of entries including empty ones.
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn get(&self, id: LsaId) -> Option<&LsaEntry> {
        self.entries.get(id)
    }
    /// Access for changes of anything. The dispatcher will look at the entry.
    pub fn get_mut(&mut self, id: LsaId) -> Option<&mut LsaEntry> {
        let e = self.entries.get_mut(id)?;
        e.check_at = Btime::ZERO;
        self.next_check = Btime::ZERO;
        Some(e)
    }
    /// Access for changes which the dispatcher is not interested in: counting of
    /// references to an LSA which is not being flushed, and the calculation of routes.
    pub fn get_quietly(&mut self, id: LsaId) -> Option<&mut LsaEntry> {
        self.entries.get_mut(id)
    }
    /// Entry with a body (`ospf_hash_find`).
    pub fn find(&self, k: LsaKey) -> Option<LsaId> {
        self.find_any(k).filter(|id| self[*id].has_body())
    }
    /// Entry in any state.
    pub fn find_any(&self, k: LsaKey) -> Option<LsaId> {
        self.index.find(self.hash(k), |id| self[*id].key() == k).copied()
    }
    /// Find or create an entry (`ospf_hash_get`).
    pub fn get_or_insert(&mut self, k: LsaKey) -> LsaId {
        self.find_any(k).unwrap_or_else(|| self.insert(k))
    }
    /// Create an entry which is not there.
    pub fn insert(&mut self, k: LsaKey) -> LsaId {
        self.next_check = Btime::ZERO;
        self.fragments += self.is_fragment(k) as usize;
        let id = self.entries.insert(LsaEntry {
            lsa: LsaHeader { type_raw: k.ty.0, id: k.id, rt: k.rt, sn: LSA_ZEROSEQNO, ..LsaHeader::default() },
            ty: k.ty,
            domain: k.domain,
            init_age: 0,
            body: LsaBody::new(),
            next: None,
            inst_time: Btime(0),
            check_at: Btime(0),
            waiting: NeighborSet::default(),
            ret_count: 0,
            answered: Btime(0),
            gr_dirty: false,
            mode: LsaMode::Basic,
            route_slot: NO_SLOT,
            is_reachable: false,
            node: None,
        });
        let hash = self.hash(k);
        let mut index = std::mem::take(&mut self.index);
        index.insert_unique(hash, id, |id| self.hash(self[*id].key()));
        self.index = index;
        id
    }
    /// `ospf_hash_delete`
    pub fn remove(&mut self, id: LsaId) {
        let Some(e) = self.entries.get(id) else { return };
        if let Ok(item) = self.index.find_entry(self.hash(e.key()), |x| *x == id) {
            item.remove();
        }
        self.fragments -= self.is_fragment(e.key()) as usize;
        self.entries.remove(id);
    }

    /// All entries in no particular order.
    pub fn iter(&self) -> impl Iterator<Item = (LsaId, &LsaEntry)> {
        self.entries.iter()
    }
    /// The same for changes which the dispatcher is not interested in.
    pub fn for_each(&mut self, f: impl FnMut(LsaId, &mut LsaEntry)) {
        self.entries.for_each_mut(f)
    }
    /// Next entry of a walk which allows any changes of the database.
    pub fn next(&self, c: &mut LsdbCursor) -> Option<LsaId> {
        let id = self.entries.next_from(c.0)?;
        c.0 = id.index() + 1;
        Some(id)
    }
    /// The same for a walk through a part.
    pub fn next_in(&self, span: LsdbSpan, c: &mut LsdbCursor) -> Option<LsaId> {
        self.next(c).filter(|id| id.index() < span.end)
    }

    /// Entries which were changed or whose time has come.
    pub fn take_due(&mut self, now: Btime) -> Vec<LsaId> {
        let mut due = vec![];
        if now < self.next_check {
            return due;
        }
        let mut next = Btime::INFINITY;
        self.entries.for_each_mut(|id, e| {
            if e.check_at <= now {
                due.push(id);
            } else {
                next = next.min(e.check_at);
            }
        });
        self.next_check = next;
        due
    }
    /// Nothing has to be done with an unchanged entry before the given time.
    pub fn set_check(&mut self, id: LsaId, at: Btime) {
        if let Some(e) = self.entries.get_mut(id) {
            e.check_at = at;
            self.next_check = self.next_check.min(at);
        }
    }
    #[cfg(test)]
    pub fn let_time_pass(&mut self, t: Btime) {
        let shift = |at: &mut Btime| *at = if at.is_zero() { *at } else { (*at - t).max(Btime(1)) };
        shift(&mut self.next_check);
        self.entries.for_each_mut(|_, e| {
            e.inst_time -= t;
            shift(&mut e.check_at);
        });
    }

    /// Router-LSA with a body. In OSPFv3, it is the one with the lowest identifier
    /// among those which are not being flushed, if there is any
    /// (`ospf_hash_find_rt`).
    pub fn find_rt(&self, domain: u32, rt: u32) -> Option<LsaId> {
        let k = LsaKey { domain, ty: LsaType::RT, id: rt, rt };
        if self.ospf2 {
            return self.find(k);
        }
        if self.fragments == 0 {
            return self.find(LsaKey { id: 0, ..k });
        }
        let with_body = self.in_bucket(k).filter(|id| self[*id].has_body());
        with_body.min_by_key(|id| (self[*id].is_max_age(), self[*id].lsa.id))
    }
    /// Router-LSAs of the same router in OSPFv3 as the given one, which are not being
    /// flushed, in the order of identifiers.
    pub fn router_fragments(&self, id: LsaId) -> SmallVec<[LsaId; 2]> {
        let k = self[id].key();
        let is_live = |id: &LsaId| self[*id].has_body() && !self[*id].is_max_age() && self[*id].lsa.rt == k.rt;
        if self.fragments == 0 {
            return Some(id).into_iter().filter(is_live).collect();
        }
        let mut list: SmallVec<_> = self.in_bucket(k).filter(is_live).collect();
        list.sort_by_key(|id| self[*id].lsa.id);
        list
    }
    /// Network-LSA (`ospf_hash_find_net`): in OSPFv2, `id` is the address of the
    /// designated router, in OSPFv3, it is its router ID and `nif` is its interface
    /// identifier.
    pub fn find_net(&self, domain: u32, id: u32, nif: u32) -> Option<LsaId> {
        if !self.ospf2 {
            return self.find(LsaKey { domain, ty: LsaType::NET, id: nif, rt: id });
        }
        let k = LsaKey { domain, ty: LsaType::NET, id, rt: 0 };
        let with_body = self.in_bucket(k).filter(|x| self[*x].has_body());
        // There is just one, unless the router has changed its ID.
        with_body.max_by_key(|x| (!self[*x].is_max_age(), self[*x].inst_time, self[*x].lsa.rt))
    }

    /// All network-LSAs of OSPFv2 with an address of a designated router.
    pub fn networks(&self, domain: u32, id: u32) -> impl Iterator<Item = LsaId> + '_ {
        self.in_bucket(LsaKey { domain, ty: LsaType::NET, id, rt: 0 })
    }

    /// LSAs of an area.
    pub fn area_lsas(&self, area: u32) -> Vec<LsaId> {
        let in_area = |e: &LsaEntry| e.ty.scope() == LsaScope::Area && e.domain == area;
        self.iter().filter(|(_, e)| in_area(e)).map(|(id, _)| id).collect()
    }
}

impl std::ops::Index<LsaId> for Lsdb {
    type Output = LsaEntry;
    #[track_caller]
    fn index(&self, id: LsaId) -> &LsaEntry {
        &self.entries[id]
    }
}
impl std::ops::IndexMut<LsaId> for Lsdb {
    #[track_caller]
    fn index_mut(&mut self, id: LsaId) -> &mut LsaEntry {
        self.get_mut(id).expect("stale identifier")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(ty: LsaType, id: u32, rt: u32) -> LsaKey {
        LsaKey { domain: 0, ty, id, rt }
    }

    #[test]
    fn walks_during_changes() {
        let mut db = Lsdb::new(true);
        let ids: Vec<_> = (0..1000).map(|i| db.get_or_insert(key(LsaType::EXT, i, 1))).collect();
        assert_eq!(db.get_or_insert(key(LsaType::EXT, 7, 1)), ids[7]);
        let mut c = LsdbCursor::default();
        assert!((0..500).all(|i| db.next(&mut c) == Some(ids[i])));
        // Most of them disappear, and new ones take their places.
        (0..990).filter(|i| i % 100 != 0).for_each(|i| db.remove(ids[i]));
        db.remove(ids[3]);
        let more: Vec<_> = (0..50).map(|i| db.get_or_insert(key(LsaType::EXT, i + 1, 2))).collect();
        assert_eq!((db.len(), db.iter().count()), (70, 70));
        let rest: Vec<_> = std::iter::from_fn(|| db.next(&mut c)).collect();
        let is_old = |i: &usize| i.is_multiple_of(100) || *i >= 990;
        let expected: Vec<_> = (500..1000).filter(is_old).map(|i| ids[i]).collect();
        assert_eq!(rest.iter().copied().filter(|id| db[*id].lsa.rt == 1).collect::<Vec<_>>(), expected);
        assert_eq!(db.find_any(key(LsaType::EXT, 3, 1)), None);
        assert_eq!(db.find_any(key(LsaType::EXT, 3, 2)), Some(more[2]));
    }

    #[test]
    fn parts_of_the_database() {
        let mut db = Lsdb::new(true);
        let ids: Vec<_> = (0..600).map(|i| db.insert(key(LsaType::EXT, i, 1))).collect();
        let mut span = LsdbSpan::default();
        let walk = |span: LsdbSpan| {
            let mut c = span.cursor();
            std::iter::from_fn(|| db.next_in(span, &mut c)).collect::<Vec<_>>()
        };
        assert_eq!(walk(span), []);
        span.extend(ids[300]);
        assert_eq!(walk(span), ids[300..301]);
        span.extend(ids[310]);
        span.extend(ids[305]);
        assert_eq!(walk(span), ids[300..311]);
        span.extend(ids[0]);
        span.extend(ids[599]);
        assert_eq!(walk(span), ids);
    }

    #[test]
    fn many_neighbors() {
        let mut s = NeighborSet::default();
        let all = [0, 5, 31, 32, 64, 130, 300];
        for i in all {
            assert!(!s.contains(i) && !s.remove(i) && s.insert(i, false) && !s.has_change(i));
            assert!(!s.insert(i, true) && s.has_change(i) && !s.insert(i, false) && s.has_change(i));
        }
        assert!((0..400).all(|i| s.contains(i) == all.contains(&i)));
        assert!(s.remove(64) && !s.contains(64) && s.contains(0) && s.contains(130));
        assert!(s.remove(5) && !s.remove(5) && s.insert(5, false) && !s.has_change(5));
    }

    /// Any change makes the dispatcher look at the entry.
    #[test]
    fn checks_of_entries() {
        let mut db = Lsdb::new(true);
        let ids: Vec<_> = (0..3).map(|i| db.insert(key(LsaType::EXT, i, 1))).collect();
        assert_eq!(db.take_due(Btime(5)), ids);
        ids.iter().zip([30, 20, 40]).for_each(|(id, at)| db.set_check(*id, Btime(at)));
        assert_eq!(db.take_due(Btime(19)), []);
        db.get_quietly(ids[0]).unwrap().ret_count = 1;
        assert_eq!(db.take_due(Btime(20)), [ids[1]]);
        db.set_check(ids[1], Btime(50));
        db[ids[2]].ret_count = 1;
        assert_eq!(db.take_due(Btime(21)), [ids[2]]);
        db.set_check(ids[2], Btime(60));
        assert_eq!(db.take_due(Btime(29)), []);
        let new = db.insert(key(LsaType::EXT, 9, 1));
        assert_eq!(db.take_due(Btime(29)), [new]);
        assert_eq!(db.take_due(Btime(100)).len(), 4);
    }

    /// The same LSAs are found whether there are divided ones in the database or not.
    #[test]
    fn fragments_of_routers() {
        let mut seed = 3u64;
        let mut rnd = move |n: u32| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) as u32 % n
        };
        for ospf2 in [false, true] {
            let mut db = Lsdb::new(ospf2);
            let mut had_none = 0;
            for step in 0..4000 {
                let id = if rnd(3) == 0 { rnd(3) } else { 0 };
                // All fragments disappear in every other part.
                let is_removed = if id != 0 && step % 400 >= 200 { true } else { rnd(10) < 4 };
                let ty = if rnd(4) == 0 { LsaType::NET } else { LsaType::RT };
                let k = LsaKey { domain: rnd(2), ty, id, rt: rnd(3) };
                if !is_removed {
                    let new = db.get_or_insert(k);
                    db[new].body = vec![0; if rnd(5) == 0 { 0 } else { 4 }].into();
                    db[new].lsa.age = if rnd(5) == 0 { LSA_MAXAGE } else { 1 };
                } else if let Some(old) = db.find_any(k) {
                    db.remove(old);
                }
                had_none += (db.fragments == 0 && db.len() > 0) as u32;
                for (id, e) in db.iter().filter(|(_, e)| e.ty == LsaType::RT) {
                    let is_part = |x: &LsaEntry| {
                        let same = (x.ty, x.domain, x.lsa.rt) == (e.ty, e.domain, e.lsa.rt);
                        same && (!ospf2 || x.lsa.id == e.lsa.id) && x.has_body() && !x.is_max_age()
                    };
                    let mut all: Vec<_> = db.iter().filter(|(_, x)| is_part(x)).map(|(id, _)| id).collect();
                    all.sort_by_key(|id| db[*id].lsa.id);
                    assert_eq!(db.router_fragments(id).to_vec(), all);
                }
                for (domain, rt) in [(0, 0), (0, 1), (1, 2)].into_iter().filter(|_| !ospf2) {
                    let is_it = |x: &LsaEntry| (x.ty, x.domain, x.lsa.rt) == (LsaType::RT, domain, rt);
                    let with_body = db.iter().filter(|(_, x)| is_it(x) && x.has_body());
                    let best = with_body.min_by_key(|(_, x)| (x.is_max_age(), x.lsa.id));
                    assert_eq!(db.find_rt(domain, rt), best.map(|(id, _)| id));
                }
            }
            assert!((300..3000).contains(&had_none) || ospf2, "{had_none}");
        }
    }

    /// Router-LSAs of OSPFv3 and network-LSAs of OSPFv2 are found by a part of the key.
    #[test]
    fn incomplete_keys() {
        let with_body = |db: &mut Lsdb, k: LsaKey, age: u16| {
            let id = db.get_or_insert(k);
            db[id].body = [0; 4].into();
            db[id].lsa.age = age;
            id
        };
        let mut db = Lsdb::new(false);
        let _second = with_body(&mut db, key(LsaType::RT, 5, 1), 0);
        let first = with_body(&mut db, key(LsaType::RT, 4, 1), 0);
        with_body(&mut db, key(LsaType::RT, 1, 1), LSA_MAXAGE);
        with_body(&mut db, key(LsaType::RT, 1, 2), 0);
        assert_eq!(db.find_rt(0, 1), Some(first));
        let fragments: Vec<_> = db.router_fragments(first).iter().map(|id| db[*id].lsa.id).collect();
        assert_eq!(fragments, [4, 5]);
        assert_eq!(db.find_rt(0, 3), None);

        let mut db = Lsdb::new(true);
        with_body(&mut db, key(LsaType::NET, 9, 7), LSA_MAXAGE);
        let live = with_body(&mut db, key(LsaType::NET, 9, 6), 0);
        db.get_or_insert(key(LsaType::NET, 9, 8));
        assert_eq!(db.find_net(0, 9, 0), Some(live));
        db.remove(live);
        assert!(db.find_net(0, 9, 0).is_some_and(|id| db[id].lsa.rt == 7));
    }
}
