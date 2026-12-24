//! Link state database: storage of LSAs (`struct top_graph` and the list `lsal`
//! of the C code). Origination and aging are in [`crate::topology`].

use crate::lsa::{LsaBody, LsaHeader, LsaScope, LsaType, LSA_MAXAGE, LSA_ZEROSEQNO};
use crate::rt::SpfNode;
use bird_core::arena::{Arena, Id};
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
    pub lsa: LsaHeader,
    pub ty: LsaType,
    pub domain: u32,
    /// Value of `lsa.age` at `inst_time`.
    pub init_age: u16,
    pub body: Option<LsaBody>,
    pub next: Option<Box<NextLsa>>,
    /// Time of installation, zero for a new entry.
    pub inst_time: Btime,
    /// Number of retransmission lists and flood queues with this entry. The body
    /// is not removed until it is zero.
    pub ret_count: u32,
    /// Time when it was sent as a response to an older one, zero if never.
    pub answered: Btime,
    /// Own LSA received during a graceful restart, removed unless originated again.
    pub gr_dirty: bool,
    pub mode: LsaMode,
    /// Result of the calculation of routes: the router or network is reachable.
    /// External LSAs are marked when their boundary router was.
    pub is_reachable: bool,
    /// State of the calculation for router-LSAs and network-LSAs.
    pub node: Option<Box<SpfNode>>,
}
pub type LsaId = Id<LsaEntry>;

impl LsaEntry {
    pub fn key(&self) -> LsaKey {
        LsaKey { domain: self.domain, ty: self.ty, id: self.lsa.id, rt: self.lsa.rt }
    }
    pub fn is_max_age(&self) -> bool {
        self.lsa.age == LSA_MAXAGE
    }
    /// Real age, regardless of flushing.
    pub fn age_at(&self, now: Btime) -> u16 {
        let age = self.init_age as i64 + (now - self.inst_time).to_s();
        age.clamp(0, LSA_MAXAGE as i64) as u16
    }
    /// Body, empty when there is none.
    pub fn body(&self) -> &[u8] {
        self.body.as_deref().unwrap_or(&[])
    }
    /// Distance of a router or a network.
    pub fn dist(&self) -> u32 {
        self.node.as_ref().map_or(0, |n| n.dist)
    }
}

/// Position in the list of LSAs, for walks which survive changes of the
/// database. LSAs added later are visited too.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct LsdbCursor {
    /// Number of the last LSA.
    last: u64,
    /// Where the next one was in the list, unless that has been compacted since.
    index: usize,
}

pub struct Lsdb {
    ospf2: bool,
    entries: Arena<LsaEntry>,
    index: HashTable<LsaId>,
    hasher: DefaultHashBuilder,
    /// Numbered in the order of creation. Removed entries are left out later.
    list: Vec<(u64, LsaId)>,
    last_order: u64,
}

impl Lsdb {
    pub fn new(ospf2: bool) -> Lsdb {
        Lsdb {
            ospf2,
            entries: Arena::new(),
            index: HashTable::new(),
            hasher: DefaultHashBuilder::default(),
            list: vec![],
            last_order: 0,
        }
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
        let k = self.bucket(k);
        let join = |a: u32, b: u32| (a as u64) << 32 | b as u64;
        self.hasher.hash_one((join(k.domain, k.ty.0 as u32), join(k.id, k.rt)))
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
    pub fn get_mut(&mut self, id: LsaId) -> Option<&mut LsaEntry> {
        self.entries.get_mut(id)
    }
    /// Entry with a body (`ospf_hash_find`).
    pub fn find(&self, k: LsaKey) -> Option<LsaId> {
        self.find_any(k).filter(|id| self[*id].body.is_some())
    }
    /// Entry in any state.
    pub fn find_any(&self, k: LsaKey) -> Option<LsaId> {
        self.index.find(self.hash(k), |id| self[*id].key() == k).copied()
    }
    /// Find or create an entry (`ospf_hash_get`). New entries go to the end of
    /// the list.
    pub fn get_or_insert(&mut self, k: LsaKey) -> LsaId {
        if let Some(id) = self.find_any(k) {
            return id;
        }
        let id = self.entries.insert(LsaEntry {
            lsa: LsaHeader { type_raw: k.ty.0, id: k.id, rt: k.rt, sn: LSA_ZEROSEQNO, ..LsaHeader::default() },
            ty: k.ty,
            domain: k.domain,
            init_age: 0,
            body: None,
            next: None,
            inst_time: Btime(0),
            ret_count: 0,
            answered: Btime(0),
            gr_dirty: false,
            mode: LsaMode::Basic,
            is_reachable: false,
            node: None,
        });
        let hash = self.hash(k);
        let mut index = std::mem::take(&mut self.index);
        index.insert_unique(hash, id, |id| self.hash(self[*id].key()));
        self.index = index;

        if self.list.len() > 2 * self.entries.len() + 16 {
            self.list.retain(|(_, id)| self.entries.get(*id).is_some());
        }
        self.last_order += 1;
        self.list.push((self.last_order, id));
        id
    }
    /// `ospf_hash_delete`
    pub fn remove(&mut self, id: LsaId) {
        let Some(e) = self.entries.get(id) else { return };
        if let Ok(item) = self.index.find_entry(self.hash(e.key()), |x| *x == id) {
            item.remove();
        }
        self.entries.remove(id);
    }

    /// All entries in the order of creation.
    pub fn iter(&self) -> impl Iterator<Item = (LsaId, &LsaEntry)> {
        self.list.iter().filter_map(|(_, id)| Some((*id, self.get(*id)?)))
    }
    /// The same for changes of entries.
    pub fn for_each(&mut self, mut f: impl FnMut(LsaId, &mut LsaEntry)) {
        for (_, id) in &self.list {
            if let Some(e) = self.entries.get_mut(*id) {
                f(*id, e);
            }
        }
    }
    /// Next entry of a walk which allows any changes of the database.
    pub fn next(&self, c: &mut LsdbCursor) -> Option<LsaId> {
        let is_visited = |i: usize| self.list.get(i).is_some_and(|x| x.0 <= c.last);
        let is_right = c.index <= self.list.len() && !is_visited(c.index);
        if !is_right || c.index > 0 && !is_visited(c.index - 1) {
            c.index = self.list.partition_point(|x| x.0 <= c.last);
        }
        let mut rest = self.list[c.index..].iter();
        let i = rest.position(|(_, id)| self.get(*id).is_some())?;
        let (last, id) = self.list[c.index + i];
        *c = LsdbCursor { last, index: c.index + i + 1 };
        Some(id)
    }

    /// Router-LSA with a body. In OSPFv3, it is the one with the lowest identifier
    /// among those which are not being flushed, if there is any
    /// (`ospf_hash_find_rt`).
    pub fn find_rt(&self, domain: u32, rt: u32) -> Option<LsaId> {
        let k = LsaKey { domain, ty: LsaType::RT, id: rt, rt };
        if self.ospf2 {
            return self.find(k);
        }
        let with_body = self.in_bucket(k).filter(|id| self[*id].body.is_some());
        with_body.min_by_key(|id| (self[*id].is_max_age(), self[*id].lsa.id))
    }
    /// Router-LSAs of a router in OSPFv3 which are not being flushed, in the order
    /// of identifiers.
    pub fn router_fragments(&self, domain: u32, rt: u32) -> SmallVec<[LsaId; 2]> {
        let k = LsaKey { domain, ty: LsaType::RT, id: rt, rt };
        let is_live = |id: &LsaId| self[*id].body.is_some() && !self[*id].is_max_age() && self[*id].lsa.rt == rt;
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
        let with_body = self.in_bucket(k).filter(|x| self[*x].body.is_some());
        // There is just one, unless the router has changed its ID.
        with_body.max_by_key(|x| (!self[*x].is_max_age(), self[*x].inst_time, self[*x].lsa.rt))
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
        &mut self.entries[id]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(ty: LsaType, id: u32, rt: u32) -> LsaKey {
        LsaKey { domain: 0, ty, id, rt }
    }
    fn walk(db: &Lsdb, c: &mut LsdbCursor) -> Vec<u32> {
        std::iter::from_fn(|| db.next(c)).map(|id| db[id].lsa.id).collect()
    }

    #[test]
    fn list_in_the_order_of_creation() {
        let mut db = Lsdb::new(true);
        let ids: Vec<_> = (0..1000).map(|i| db.get_or_insert(key(LsaType::EXT, i, 1))).collect();
        assert_eq!(db.get_or_insert(key(LsaType::EXT, 7, 1)), ids[7]);
        let mut c = LsdbCursor::default();
        assert!((0..500).all(|i| db.next(&mut c) == Some(ids[i])));
        // Most of them disappear, so the list is compacted during the walk.
        (0..990).filter(|i| i % 100 != 0).for_each(|i| db.remove(ids[i]));
        db.remove(ids[3]);
        let more: Vec<_> = (0..50).map(|i| db.get_or_insert(key(LsaType::EXT, i + 1, 2))).collect();
        assert!(db.list.len() < 200 && db.len() == 70, "{} {}", db.list.len(), db.len());
        let expected: Vec<u32> = (500..1000).filter(|i| i % 100 == 0 || *i >= 990).chain(1..=50).collect();
        assert_eq!(walk(&db, &mut c), expected);
        // The walk continues with entries added after its end.
        db.get_or_insert(key(LsaType::EXT, 51, 2));
        assert_eq!(walk(&db, &mut c), [51]);
        assert_eq!(db.iter().count(), 71);
        assert_eq!(db.find_any(key(LsaType::EXT, 3, 1)), None);
        assert_eq!(db.find_any(key(LsaType::EXT, 3, 2)), Some(more[2]));
    }

    /// Router-LSAs of OSPFv3 and network-LSAs of OSPFv2 are found by a part of the key.
    #[test]
    fn incomplete_keys() {
        let with_body = |db: &mut Lsdb, k: LsaKey, age: u16| {
            let id = db.get_or_insert(k);
            db[id].body = Some(Rc::new([0; 4]));
            db[id].lsa.age = age;
            id
        };
        let mut db = Lsdb::new(false);
        let _second = with_body(&mut db, key(LsaType::RT, 5, 1), 0);
        let first = with_body(&mut db, key(LsaType::RT, 4, 1), 0);
        with_body(&mut db, key(LsaType::RT, 1, 1), LSA_MAXAGE);
        with_body(&mut db, key(LsaType::RT, 1, 2), 0);
        assert_eq!(db.find_rt(0, 1), Some(first));
        let fragments: Vec<_> = db.router_fragments(0, 1).iter().map(|id| db[*id].lsa.id).collect();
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
