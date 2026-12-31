//! Database of link states: what an IGP knows about routers, links and segments of its areas. It
//! is for protocols which compute paths, such as segment routing and RSVP-TE. The original has
//! nothing like it.
//!
//! The unit is everything that one router says in one area, [`LsNode`]. It is replaced as a
//! whole, so readers may keep old records as long as they want. The IGP publishes just while
//! somebody reads:
//!
//! 1. It asks for calls by [`Core::ls_watch_wishes`] when it starts.
//! 2. At its start, at such a call and for a new area it calls [`Core::ls_begin_area`]. When this
//!    returns true, it publishes the whole area by [`Core::ls_put`] and [`Core::ls_put_neighbor`],
//!    and then calls [`Core::ls_done`].
//! 3. Later it publishes changes in the same way. They are ignored while the area is not there, so
//!    [`Core::ls_area`] tells whether it is worth to prepare them.
//! 4. When nobody reads any more, or when the IGP goes down, its records are dropped here.
//!
//! The other direction are wishes of readers: what the IGP should announce about this router and
//! its links. They are structures and not octets, as each IGP has an encoding of its own.
//!
//! Readers know the IGP by its name, which stays when a new configuration replaces the instance.
//! All hooks are called through the deferred queue.

use crate::evloop::{Hook, Owner, TimerId};
use crate::iface::Iface;
use crate::proto::ProtoId;
use crate::Core;
use bird_lib::{Btime, IpAddr, NetAddr};
use smallvec::SmallVec;
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::rc::Rc;

// Records

/// Area of a running IGP.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct LsArea {
    pub proto: ProtoId,
    pub area: u32,
}

/// Router by its router ID, or a network by the router ID and the interface of its designated
/// router: its address in OSPFv2, its number in OSPFv3.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub enum LsKey {
    Router(u32),
    Network { dr: u32, id: u32 },
}

/// What one router or network says in one area. Addresses which are not known are
/// [`IpAddr::NONE`], and numbers of interfaces 0.
#[derive(Clone, PartialEq, Debug)]
pub struct LsNode {
    pub key: LsKey,
    /// The IGP has a way to it. Records of others may be old: nobody withdraws those of a router
    /// which has failed.
    pub reachable: bool,
    /// Address of the router which does not depend on any interface (RFC 3630 2.4.1).
    pub te_addr: IpAddr,
    pub links: Vec<LsLink>,
    /// Only those with a SID.
    pub prefixes: Vec<LsPrefix>,
    /// `None` when the router does not do segment routing.
    pub sr: Option<Box<SrCaps>>,
}

impl LsNode {
    /// Without any links.
    pub fn new(key: LsKey) -> LsNode {
        LsNode { key, reachable: true, te_addr: IpAddr::NONE, links: vec![], prefixes: vec![], sr: None }
    }
}

/// One direction of a link: from the router or network of the record to another one.
#[derive(Clone, PartialEq, Debug)]
pub struct LsLink {
    pub to: LsKey,
    pub local: IpAddr,
    /// Not known on networks with several routers.
    pub remote: IpAddr,
    pub local_id: u32,
    pub remote_id: u32,
    /// Metric of the IGP, 0 from a network to its routers.
    pub metric: u32,
    /// `None` when the link is not announced for traffic engineering.
    pub te: Option<Box<TeAttrs>>,
    pub sids: SmallVec<[AdjSid; 1]>,
    /// Number of labels which can be added on this link, if it is announced. It goes before
    /// [`SrCaps::max_depth`] (RFC 8476 4).
    pub max_depth: Option<u8>,
}

impl LsLink {
    /// Without addresses and attributes.
    pub fn new(to: LsKey, metric: u32) -> LsLink {
        LsLink {
            to,
            local: IpAddr::NONE,
            remote: IpAddr::NONE,
            local_id: 0,
            remote_id: 0,
            metric,
            te: None,
            sids: SmallVec::new(),
            max_depth: None,
        }
    }
}

/// Attributes of a link for traffic engineering (RFC 3630 2.5, RFC 4203 1, RFC 7471 4).
#[derive(Clone, Default, PartialEq, Debug)]
pub struct TeAttrs {
    pub metric: Option<u32>,
    pub groups: Groups,
    /// Shared risk link groups.
    pub srlg: Vec<u32>,
    pub bandwidth: Bandwidth,
    /// Microseconds.
    pub delay: Option<u32>,
}

/// Bandwidth of a link in octets per second, as in LSAs.
#[derive(Clone, Copy, Default, PartialEq, Debug)]
pub struct Bandwidth {
    pub maximum: f32,
    pub reservable: f32,
    /// What can be reserved with a setup priority from 0 to 7.
    pub unreserved: [f32; 8],
}

/// Set of administrative groups of a link, also called colors or affinities. They have numbers
/// from 0 (RFC 3630 2.5.9, RFC 7308).
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct Groups(SmallVec<[u32; 4]>);

impl Groups {
    /// Highest number accepted in configurations. Others may use more of them.
    pub const MAX: u32 = 1023;

    /// Bits as in LSAs: the first word has groups 0 to 31, 0 is the least significant bit.
    pub fn from_words(words: impl IntoIterator<Item = u32>) -> Groups {
        let mut list: SmallVec<_> = words.into_iter().collect();
        // Groups which are not announced count as not set (RFC 7308 2.3.2).
        while list.last() == Some(&0) {
            list.pop();
        }
        Groups(list)
    }
    pub fn insert(&mut self, group: u32) {
        let word = group as usize / 32;
        if self.0.len() <= word {
            self.0.resize(word + 1, 0);
        }
        self.0[word] |= 1 << (group % 32);
    }
    /// The bits in the same order as in [`Groups::from_words`], without words behind the last group.
    pub fn words(&self) -> impl Iterator<Item = u32> + '_ {
        self.0.iter().copied()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    /// Is there a common group?
    pub fn intersects(&self, o: &Groups) -> bool {
        self.0.iter().zip(&o.0).any(|(a, b)| a & b != 0)
    }
    /// Has this set all groups of the other one?
    pub fn contains(&self, o: &Groups) -> bool {
        let missing = |(i, wanted): (usize, &u32)| wanted & !self.0.get(i).copied().unwrap_or(0) != 0;
        !o.0.iter().enumerate().any(missing)
    }
    /// In ascending order.
    pub fn iter(&self) -> impl Iterator<Item = u32> + '_ {
        let bits = |(i, w): (usize, &u32)| {
            let w = *w;
            (0..32).filter(move |b| w & 1 << b != 0).map(move |b| i as u32 * 32 + b)
        };
        self.0.iter().enumerate().flat_map(bits)
    }
}

impl FromIterator<u32> for Groups {
    fn from_iter<T: IntoIterator<Item = u32>>(list: T) -> Groups {
        let mut groups = Groups::default();
        list.into_iter().for_each(|g| groups.insert(g));
        groups
    }
}

// Records of segment routing

/// What a router can do (RFC 8665 3, RFC 8476 2).
#[derive(Clone, Default, PartialEq, Debug)]
pub struct SrCaps {
    /// Algorithms for paths, 0 is the shortest path.
    pub algorithms: SmallVec<[u8; 4]>,
    /// Labels for indexes of SIDs, called SRGB.
    pub global: LabelBlocks,
    /// Labels reserved for local segments, called SRLB.
    pub local: LabelBlocks,
    /// Number of labels which the router can add to a packet, if it says so.
    pub max_depth: Option<u8>,
    /// The router announces SIDs of others, with this preference.
    pub server_preference: Option<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LabelBlock {
    pub start: u32,
    pub length: u32,
}

/// Blocks of labels in the order in which they were announced, with the first index of each.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct LabelBlocks(SmallVec<[(u32, LabelBlock); 1]>);

impl LabelBlocks {
    /// Labels below are reserved.
    pub const FIRST: u32 = 16;
    const END: u32 = 1 << 20;

    /// When any of the blocks is wrong or two of them overlap, there are none (RFC 8660 2.3).
    pub fn new(blocks: impl IntoIterator<Item = LabelBlock>) -> LabelBlocks {
        let list: Vec<LabelBlock> = blocks.into_iter().collect();
        let mut sorted = list.clone();
        sorted.sort_unstable_by_key(|b| b.start);
        let end = |b: &LabelBlock| b.start.saturating_add(b.length);
        let is_right = |b: &LabelBlock| b.start >= Self::FIRST && b.length > 0 && end(b) <= Self::END;
        let is_valid = sorted.iter().all(is_right) && sorted.windows(2).all(|w| end(&w[0]) <= w[1].start);
        if !is_valid {
            return LabelBlocks::default();
        }
        let with_index = |end: &mut u32, b: LabelBlock| {
            *end += b.length;
            Some((*end - b.length, b))
        };
        LabelBlocks(list.into_iter().scan(0, with_index).collect())
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn iter(&self) -> impl Iterator<Item = LabelBlock> + '_ {
        self.0.iter().map(|(_, b)| *b)
    }
    /// Blocks with the index of their first labels.
    pub fn with_indexes(&self) -> impl Iterator<Item = (u32, LabelBlock)> + '_ {
        self.0.iter().copied()
    }
    /// Label for an index, if the blocks are large enough (RFC 8660 2.4).
    pub fn label(&self, index: u32) -> Option<u32> {
        let (before, _) = self.0.split_at(self.0.partition_point(|(first, _)| *first <= index));
        let (first, b) = before.last()?;
        (index - first < b.length).then(|| b.start + (index - first))
    }
}
/// The first and the last label of each block
impl fmt::Display for LabelBlocks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, b) in self.iter().enumerate() {
            write!(f, "{}{}-{}", if i > 0 { " " } else { "" }, b.start, b.start + (b.length - 1))?;
        }
        if self.is_empty() {
            f.write_str("none")
        } else {
            Ok(())
        }
    }
}

/// Prefix with its segments.
#[derive(Clone, PartialEq, Debug)]
pub struct LsPrefix {
    pub net: NetAddr,
    pub flags: PrefixFlags,
    pub sids: SmallVec<[PrefixSid; 1]>,
}

bitflags::bitflags! {
    /// Flags of a prefix; each IGP has other numbers for them.
    #[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
    pub struct PrefixFlags: u8 {
        /// The router is attached to it, also when it announces it as one of another area.
        const ATTACHED = 1;
        /// It is an address by which others know just this router.
        const NODE = 2;
        /// Several routers have it.
        const ANYCAST = 4;
        /// The router can process entropy labels.
        const ENTROPY = 8;
        /// It was passed on from another area.
        const INTER_AREA = 0x10;
        /// Its SIDs were given by a mapping server.
        const MAPPED = 0x20;
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PrefixSid {
    pub algorithm: u8,
    pub flags: SidFlags,
    pub sid: SidValue,
    /// Following prefixes of the same length which have the next SIDs, this one included.
    pub count: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SidValue {
    /// Every router has a label for it in its own block.
    Index(u32),
    /// Label of the router which has announced it.
    Label(u32),
}

/// SID of a link.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AdjSid {
    /// Router ID of the other end.
    pub neighbor: u32,
    pub flags: SidFlags,
    pub weight: u8,
    pub label: u32,
}

bitflags::bitflags! {
    /// Flags of SIDs. The first two are for prefixes, the others for links.
    #[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
    pub struct SidFlags: u8 {
        /// The router before must not remove the label.
        const NO_PHP = 1;
        /// It should replace the label by explicit null.
        const EXPLICIT_NULL = 2;
        /// There is a repair path for the link.
        const PROTECTED = 4;
        /// The SID is for several links.
        const GROUP = 8;
        /// The SID stays the same after a restart.
        const PERSISTENT = 0x10;
    }
}

// Wishes

/// What a protocol wants the IGP to announce about this router.
#[derive(Clone, Default, Debug)]
pub struct SrWish {
    pub caps: SrCaps,
    pub prefixes: Vec<LsPrefix>,
    /// SIDs of links to neighbors, given by the interface and the address.
    pub adjacencies: Vec<(Rc<Iface>, IpAddr, AdjSid)>,
    /// Prefixes of others.
    pub mappings: Vec<LsPrefix>,
}

/// State of an interface which concerns the IGP.
#[derive(Clone, Copy, Default, PartialEq, Debug)]
pub struct IfaceState {
    /// LDP has all labels of the neighbor.
    pub ldp_ready: bool,
    pub bandwidth: Option<Bandwidth>,
}

// Database

/// Records of one area.
#[derive(Default)]
pub struct LsTopology {
    nodes: BTreeMap<LsKey, Rc<LsNode>>,
    neighbors: HashMap<(IfaceKey, IpAddr), Neighbor>,
    /// What readers have not been told yet.
    changed: BTreeSet<LsKey>,
    are_neighbors_changed: bool,
}

impl LsTopology {
    pub fn node(&self, key: LsKey) -> Option<&Rc<LsNode>> {
        self.nodes.get(&key)
    }
    /// In the order of keys: routers before networks.
    pub fn nodes(&self) -> impl Iterator<Item = &Rc<LsNode>> {
        self.nodes.values()
    }
    /// Neighbors in no particular order: interface, address and router ID.
    pub fn neighbors(&self) -> impl Iterator<Item = (&Rc<Iface>, IpAddr, u32)> {
        self.neighbors.iter().map(|((_, addr), n)| (&n.iface, *addr, n.router))
    }
}

/// Records which have changed or are gone. The database has the new state, which may be newer
/// than this message.
#[derive(Debug)]
pub struct LsChanges {
    pub area: LsArea,
    pub nodes: Vec<LsKey>,
    /// Answers of [`Core::ls_neighbor`] have changed.
    pub neighbors: bool,
}

pub type LsHook = Rc<dyn Fn(&mut Core, &LsChanges)>;

/// Interfaces are compared by their places in memory, so they are kept together with the key.
type IfaceKey = usize;
fn key_of(i: &Rc<Iface>) -> IfaceKey {
    Rc::as_ptr(i) as IfaceKey
}

struct Neighbor {
    iface: Rc<Iface>,
    router: u32,
}

struct Reader {
    pid: ProtoId,
    igp: Rc<str>,
    hook: LsHook,
}
struct Watcher {
    pid: ProtoId,
    hook: Hook,
    /// The hook is already in the deferred queue.
    is_called: Cell<bool>,
}
struct Wish {
    pid: ProtoId,
    igp: Rc<str>,
    wish: Rc<SrWish>,
    /// Its protocol is down, but starts again.
    is_left: bool,
}
/// The wish of a protocol which starts again stays for this time. The new instance usually wants the same some
/// milliseconds later, and an LSA which was withdrawn cannot be announced again for some seconds.
const LEFT_WISHES: Btime = Btime::secs(1);
struct IfaceStates {
    iface: Rc<Iface>,
    /// By protocols; those which say nothing are not here.
    list: SmallVec<[(ProtoId, IfaceState); 1]>,
}
impl IfaceStates {
    fn sum(&self) -> IfaceState {
        IfaceState {
            ldp_ready: self.list.iter().any(|s| s.1.ldp_ready),
            bandwidth: self.list.iter().find_map(|s| s.1.bandwidth),
        }
    }
}

/// State of the module. Calls in the queue refer to readers and watchers weakly, so nobody hears
/// anything after its end.
#[derive(Default)]
pub struct LinkState {
    areas: BTreeMap<LsArea, LsTopology>,
    readers: Vec<Rc<Reader>>,
    watchers: Vec<Rc<Watcher>>,
    wishes: Vec<Wish>,
    /// Ends wishes which nobody has repeated.
    timer: Option<TimerId>,
    ifaces: HashMap<IfaceKey, IfaceStates>,
}

/// Interface for the IGP.
impl Core {
    /// Does anybody read the database of this protocol?
    pub fn ls_is_wanted(&self, igp: ProtoId) -> bool {
        let name = self.ls_name(igp);
        self.linkstate.readers.iter().any(|r| *r.igp == *name)
    }
    /// Call a hook when an answer of [`Core::ls_is_wanted`], [`Core::ls_wish`] or
    /// [`Core::ls_iface`] may have changed. The hook is not called for the present state.
    pub fn ls_watch_wishes(&mut self, igp: ProtoId, hook: Hook) {
        self.linkstate.watchers.push(Rc::new(Watcher { pid: igp, hook, is_called: Cell::new(false) }));
    }
    /// Begin to publish an area when somebody reads it and it is not there yet. If so, the result
    /// is true, and all of its records and neighbors have to follow.
    pub fn ls_begin_area(&mut self, a: LsArea) -> bool {
        let is_new = self.ls_area(a).is_none() && self.ls_is_wanted(a.proto);
        if is_new {
            self.linkstate.areas.insert(a, LsTopology::default());
        }
        is_new
    }
    /// Replace or remove the record of a router or network. Nothing happens when it is the same.
    pub fn ls_put(&mut self, a: LsArea, key: LsKey, node: Option<Rc<LsNode>>) {
        let Some(area) = self.linkstate.areas.get_mut(&a) else { return };
        if area.nodes.get(&key) == node.as_ref() {
            return;
        }
        match node {
            Some(node) => area.nodes.insert(key, node),
            None => area.nodes.remove(&key),
        };
        area.changed.insert(key);
    }
    /// Router ID of the neighbor with this address on the interface, `None` when it is lost.
    pub fn ls_put_neighbor(&mut self, a: LsArea, i: &Rc<Iface>, addr: IpAddr, router: Option<u32>) {
        let Some(area) = self.linkstate.areas.get_mut(&a) else { return };
        let key = (key_of(i), addr);
        let old = match router {
            Some(router) => area.neighbors.insert(key, Neighbor { iface: i.clone(), router }),
            None => area.neighbors.remove(&key),
        };
        area.are_neighbors_changed |= old.map(|n| n.router) != router;
    }
    /// Tell readers what has changed in the area since the last call.
    pub fn ls_done(&mut self, a: LsArea) {
        let Some(area) = self.linkstate.areas.get_mut(&a) else { return };
        let nodes: Vec<_> = std::mem::take(&mut area.changed).into_iter().collect();
        let neighbors = std::mem::take(&mut area.are_neighbors_changed);
        if !nodes.is_empty() || neighbors {
            self.ls_tell_readers(LsChanges { area: a, nodes, neighbors });
        }
    }
    /// The area does not exist any more.
    pub fn ls_remove_area(&mut self, a: LsArea) {
        let Some(area) = self.linkstate.areas.remove(&a) else { return };
        // Some may have been removed since the last message.
        let nodes: BTreeSet<_> = area.nodes.into_keys().chain(area.changed).collect();
        self.ls_tell_readers(LsChanges { area: a, nodes: nodes.into_iter().collect(), neighbors: true });
    }
    /// What the IGP should announce about this router. The first one who wants something wins.
    pub fn ls_wish(&self, igp: ProtoId) -> Option<&Rc<SrWish>> {
        let name = self.ls_name(igp);
        self.linkstate.wishes.iter().find(|w| *w.igp == *name).map(|w| &w.wish)
    }
    /// What protocols say about the interface together.
    pub fn ls_iface(&self, i: &Rc<Iface>) -> IfaceState {
        self.linkstate.ifaces.get(&key_of(i)).map(IfaceStates::sum).unwrap_or_default()
    }
}

/// Interface for readers.
impl Core {
    /// Read the database of an IGP, whether it runs or not. The hook is told about everything that
    /// is there already, and then about changes. The end of the reader ends its subscriptions,
    /// its wishes and what it says about interfaces.
    pub fn ls_subscribe(&mut self, pid: ProtoId, igp: &Rc<str>, hook: LsHook) {
        let is_first = !self.linkstate.readers.iter().any(|r| r.igp == *igp);
        let reader = Rc::new(Reader { pid, igp: igp.clone(), hook });
        self.linkstate.readers.push(reader.clone());
        if is_first {
            self.ls_call_watchers(Some(igp));
        }
        let all = |(area, t): (LsArea, &LsTopology)| LsChanges {
            area,
            nodes: t.nodes.keys().copied().collect(),
            neighbors: true,
        };
        for changes in self.ls_areas_of(igp).map(all).collect::<Vec<_>>() {
            self.ls_tell(&reader, &Rc::new(changes));
        }
    }
    pub fn ls_area(&self, a: LsArea) -> Option<&LsTopology> {
        self.linkstate.areas.get(&a)
    }
    pub fn ls_areas(&self) -> impl Iterator<Item = (LsArea, &LsTopology)> {
        self.linkstate.areas.iter().map(|(a, t)| (*a, t))
    }
    /// Areas of the IGP with this name.
    pub fn ls_areas_of<'a>(&'a self, igp: &'a str) -> impl Iterator<Item = (LsArea, &'a LsTopology)> {
        self.ls_areas().filter(move |(a, _)| self.ls_name(a.proto) == igp)
    }
    /// Router ID of the neighbor with this address on the interface.
    pub fn ls_neighbor(&self, igp: &str, i: &Rc<Iface>, addr: IpAddr) -> Option<u32> {
        self.ls_areas_of(igp).find_map(|(_, t)| t.neighbors.get(&(key_of(i), addr))).map(|n| n.router)
    }
    /// Change or withdraw what the IGP should announce about this router.
    pub fn ls_set_wish(&mut self, pid: ProtoId, igp: &Rc<str>, wish: Option<Rc<SrWish>>) {
        let list = &mut self.linkstate.wishes;
        list.retain(|w| !w.is_left || w.igp != *igp);
        let old = list.iter().position(|w| w.pid == pid && w.igp == *igp);
        match (old, wish) {
            (Some(i), Some(wish)) => list[i].wish = wish,
            (Some(i), None) => drop(list.remove(i)),
            (None, Some(wish)) => list.push(Wish { pid, igp: igp.clone(), wish, is_left: false }),
            (None, None) => return,
        }
        self.ls_call_watchers(Some(igp));
    }
    /// Report the state of an interface to all IGPs.
    pub fn ls_set_iface(&mut self, pid: ProtoId, i: &Rc<Iface>, state: IfaceState) {
        let ifaces = &mut self.linkstate.ifaces;
        let new = || IfaceStates { iface: i.clone(), list: SmallVec::new() };
        let states = ifaces.entry(key_of(i)).or_insert_with(new);
        let old = states.sum();
        match states.list.iter().position(|s| s.0 == pid) {
            Some(n) => states.list[n].1 = state,
            None => states.list.push((pid, state)),
        }
        states.list.retain(|s| s.1 != IfaceState::default());
        let is_changed = states.sum() != old;
        if states.list.is_empty() {
            ifaces.remove(&key_of(i));
        }
        if is_changed {
            self.ls_call_watchers(None);
        }
    }
}

impl Core {
    fn ls_name(&self, igp: ProtoId) -> &str {
        self.protos.get(igp).map_or("", |p| &p.name)
    }
    fn ls_tell_readers(&mut self, changes: LsChanges) {
        let igp = self.ls_name(changes.area.proto);
        let readers: Vec<_> = self.linkstate.readers.iter().filter(|r| *r.igp == *igp).cloned().collect();
        let changes = Rc::new(changes);
        readers.iter().for_each(|r| self.ls_tell(r, &changes));
    }
    fn ls_tell(&mut self, reader: &Rc<Reader>, changes: &Rc<LsChanges>) {
        let (weak, changes) = (Rc::downgrade(reader), changes.clone());
        self.defer_for(reader.pid, move |core| {
            if let Some(r) = weak.upgrade() {
                (r.hook)(core, &changes)
            }
        });
    }
    /// Wishes for one IGP have changed, or for all of them.
    fn ls_call_watchers(&mut self, igp: Option<&str>) {
        let is_concerned = |w: &&Rc<Watcher>| igp.is_none_or(|name| self.ls_name(w.pid) == name);
        let watchers = self.linkstate.watchers.iter().filter(is_concerned);
        for w in watchers.filter(|w| !w.is_called.replace(true)).cloned().collect::<Vec<_>>() {
            let weak = Rc::downgrade(&w);
            self.defer_for(w.pid, move |core| {
                if let Some(w) = weak.upgrade() {
                    w.is_called.set(false);
                    (w.hook)(core)
                }
            });
        }
    }
    fn ls_leave_wishes(&mut self, pid: ProtoId) {
        let wishes = self.linkstate.wishes.iter_mut().filter(|w| w.pid == pid);
        if wishes.map(|w| w.is_left = true).count() == 0 {
            return;
        }
        let timer = self.linkstate.timer.unwrap_or_else(|| {
            let hook = Rc::new(|core: &mut Core| {
                let is_left = |w: &mut Wish| w.is_left;
                let left: Vec<_> = core.linkstate.wishes.extract_if(.., is_left).collect();
                left.iter().for_each(|w| core.ls_call_watchers(Some(&w.igp)));
            });
            self.timer_new(Owner::Core, Btime::ZERO, Btime::ZERO, hook)
        });
        self.linkstate.timer = Some(timer);
        self.timer_start(timer, LEFT_WISHES);
    }
    /// A protocol went down, whether it was the IGP or a reader.
    pub(crate) fn ls_leave(&mut self, pid: ProtoId) {
        let state = &mut self.linkstate;
        state.watchers.retain(|w| w.pid != pid);
        let wanted: Vec<_> = state.wishes.iter().filter(|w| w.pid == pid).map(|w| w.igp.clone()).collect();
        let read: Vec<_> = state.readers.iter().filter(|r| r.pid == pid).map(|r| r.igp.clone()).collect();
        state.readers.retain(|r| r.pid != pid);
        let has_said = |s: &&IfaceStates| s.list.iter().any(|s| s.0 == pid);
        let ifaces: Vec<_> = state.ifaces.values().filter(has_said).map(|s| s.iface.clone()).collect();

        let is_gone = |a: &LsArea| a.proto == pid || !self.ls_is_wanted(a.proto);
        let areas: Vec<_> = self.ls_areas().map(|(a, _)| a).filter(is_gone).collect();
        areas.into_iter().for_each(|a| self.ls_remove_area(a));
        read.iter().for_each(|igp| self.ls_call_watchers(Some(igp)));
        if self.protos.get(pid).is_some_and(|p| p.will_start_again()) {
            self.ls_leave_wishes(pid);
        } else {
            wanted.iter().for_each(|igp| self.ls_set_wish(pid, igp, None));
        }
        ifaces.iter().for_each(|i| self.ls_set_iface(pid, i, IfaceState::default()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Example in RFC 8665 3.2 and blocks which break the rules of RFC 8660 2.3.
    #[test]
    fn blocks_of_labels() {
        let blocks = |list: &[(u32, u32)]| {
            LabelBlocks::new(list.iter().map(|&(start, length)| LabelBlock { start, length }))
        };
        let b = blocks(&[(100, 100), (1000, 100), (500, 100)]);
        assert_eq!([0, 99, 100, 200, 299].map(|i| b.label(i)), [100, 199, 1000, 500, 599].map(Some));
        assert_eq!([300, u32::MAX].map(|i| b.label(i)), [None; 2]);
        assert_eq!(b.iter().count(), 3);
        assert_eq!(blocks(&[(16, (1 << 20) - 16)]).label(0), Some(16));
        assert_eq!(blocks(&[(200, 100), (100, 100)]).label(100), Some(100), "neighbors do not overlap");
        let none = LabelBlocks::default();
        for wrong in [
            &[(100, 100), (150, 100)][..],
            &[(150, 100), (100, 51)],
            &[(15, 100)],
            &[(100, 100), (300, 0)],
            &[(1000, 1 << 20)],
            &[(100, 100), (u32::MAX, 100)],
        ] {
            assert_eq!(blocks(wrong), none, "{wrong:?}");
        }
        assert_eq!(none.label(0), None);
    }

    /// Bits as in RFC 7308 2.2.
    #[test]
    fn groups() {
        let g = Groups::from_words([1 << 31 | 1, 1]);
        assert_eq!(g.iter().collect::<Vec<_>>(), [0, 31, 32]);
        assert_eq!(g, [32, 0, 31].into_iter().collect());
        // Words without groups make no difference.
        assert_eq!(Groups::from_words([1, 0, 0]), [0].into_iter().collect());
        assert!(Groups::from_words([0, 0]).is_empty() && !g.is_empty());

        let set = |list: &[u32]| list.iter().copied().collect::<Groups>();
        assert!(g.intersects(&set(&[3, 32])) && !g.intersects(&set(&[1, 200])));
        assert!(!g.intersects(&Groups::default()));
        assert!(g.contains(&set(&[0, 32])) && g.contains(&Groups::default()));
        assert!(!g.contains(&set(&[0, 1])) && !g.contains(&set(&[0, 200])));
    }
}
