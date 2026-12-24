//! Link state database: storage of LSAs (`struct top_graph` and the list `lsal`
//! of the C code). Origination and aging are in [`crate::topology`].

use crate::lsa::{LsaBody, LsaHeader, LsaScope, LsaType, LSA_MAXAGE, LSA_ZEROSEQNO};
use crate::rt::SpfNode;
use bird_core::arena::{Arena, Id};
use bird_core::prelude::*;
use hashbrown::HashMap;
use smallvec::SmallVec;
use std::collections::BTreeMap;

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
    pub next: Option<NextLsa>,
    /// Time of installation, zero for a new entry.
    pub inst_time: Btime,
    /// Route this summary or external LSA was originated for.
    pub net: Option<NetAddr>,
    /// Number of retransmission lists and flood queues with this entry. The body
    /// is not removed until it is zero.
    pub ret_count: u32,
    /// Time when it was sent as a response to an older one, zero if never.
    pub answered: Btime,
    /// Own LSA received during a graceful restart, removed unless originated again.
    pub gr_dirty: bool,
    pub mode: LsaMode,
    /// State of the calculation of routes.
    pub spf: SpfNode,
    /// Position in the list of LSAs.
    order: u64,
}
pub type LsaId = Id<LsaEntry>;

impl LsaEntry {
    pub fn key(&self) -> LsaKey {
        LsaKey { domain: self.domain, ty: self.ty, id: self.lsa.id, rt: self.lsa.rt }
    }
    pub fn is_max_age(&self) -> bool {
        self.lsa.age == LSA_MAXAGE
    }
    /// Body, empty when there is none.
    pub fn body(&self) -> &[u8] {
        self.body.as_deref().unwrap_or(&[])
    }
}

/// Position in the list of LSAs, for walks which survive changes of the
/// database. LSAs added later are visited too.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct LsdbCursor(u64);

pub struct Lsdb {
    ospf2: bool,
    entries: Arena<LsaEntry>,
    index: HashMap<LsaKey, SmallVec<[LsaId; 1]>>,
    /// In the order of creation.
    list: BTreeMap<u64, LsaId>,
    last_order: u64,
}

impl Lsdb {
    pub fn new(ospf2: bool) -> Lsdb {
        Lsdb { ospf2, entries: Arena::new(), index: HashMap::new(), list: BTreeMap::new(), last_order: 0 }
    }
    /// LSAs which have to be found without knowing the whole key share one item of
    /// the index: router-LSAs of a router in OSPFv3 and network-LSAs with the same
    /// address in OSPFv2.
    fn bucket(&self, mut k: LsaKey) -> LsaKey {
        if self.ospf2 && k.ty == LsaType::NET {
            k.rt = 0;
        }
        if !self.ospf2 && k.ty == LsaType::RT {
            k.id = 0;
        }
        k
    }
    fn in_bucket(&self, k: LsaKey) -> impl Iterator<Item = LsaId> + '_ {
        self.index.get(&self.bucket(k)).into_iter().flatten().copied()
    }

    /// Number of entries including empty ones.
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn get(&self, id: LsaId) -> Option<&LsaEntry> {
        self.entries.get(id)
    }
    /// Entry with a body (`ospf_hash_find`).
    pub fn find(&self, k: LsaKey) -> Option<LsaId> {
        self.find_any(k).filter(|id| self[*id].body.is_some())
    }
    /// Entry in any state.
    pub fn find_any(&self, k: LsaKey) -> Option<LsaId> {
        self.in_bucket(k).find(|id| self[*id].key() == k)
    }
    /// Find or create an entry (`ospf_hash_get`). New entries go to the end of
    /// the list.
    pub fn get_or_insert(&mut self, k: LsaKey) -> LsaId {
        if let Some(id) = self.find_any(k) {
            return id;
        }
        self.last_order += 1;
        let order = self.last_order;
        let id = self.entries.insert(LsaEntry {
            lsa: LsaHeader { type_raw: k.ty.0, id: k.id, rt: k.rt, sn: LSA_ZEROSEQNO, ..LsaHeader::default() },
            ty: k.ty,
            domain: k.domain,
            init_age: 0,
            body: None,
            next: None,
            inst_time: Btime(0),
            net: None,
            ret_count: 0,
            answered: Btime(0),
            gr_dirty: false,
            mode: LsaMode::Basic,
            spf: SpfNode::default(),
            order,
        });
        let bucket = self.bucket(k);
        self.index.entry(bucket).or_default().push(id);
        self.list.insert(order, id);
        id
    }
    /// `ospf_hash_delete`
    pub fn remove(&mut self, id: LsaId) {
        let Some(e) = self.entries.remove(id) else { return };
        self.list.remove(&e.order);
        let bucket = self.bucket(e.key());
        if let Some(list) = self.index.get_mut(&bucket) {
            list.retain(|x| *x != id);
            if list.is_empty() {
                self.index.remove(&bucket);
            }
        }
    }

    /// All entries in the order of creation.
    pub fn iter(&self) -> impl Iterator<Item = (LsaId, &LsaEntry)> {
        self.list.values().map(|id| (*id, &self[*id]))
    }
    /// Identifiers of all entries in the order of creation.
    pub fn ids(&self) -> Vec<LsaId> {
        self.list.values().copied().collect()
    }
    /// Next entry of a walk which allows any changes of the database.
    pub fn next(&self, c: &mut LsdbCursor) -> Option<LsaId> {
        let (order, id) = self.list.range(c.0 + 1..).next()?;
        c.0 = *order;
        Some(*id)
    }
    /// The same without moving the cursor.
    pub fn peek(&self, c: LsdbCursor) -> Option<LsaId> {
        let mut c = c;
        self.next(&mut c)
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
        self.in_bucket(k).find(|x| self[*x].body.is_some())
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
