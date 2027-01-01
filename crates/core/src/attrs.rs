//! Route attributes: next hops, extended attributes, attribute blocks and
//! route sources (`nest/rt-attr.c`).

mod index;
mod input;
mod propagation;

pub use input::*;
pub use propagation::*;

use crate::dump::Dump;
use crate::filter::{AttrDef, Ty};
use crate::hostcache::HostEntry;
use crate::iface::{same_iface, Iface};
use crate::proto::{AttrText, ProtoClassId, ProtoId};
use crate::sets;
use crate::table::Rte;
use crate::Core;
use crate::aspath;
use bird_lib::bytes::Hex;
use bird_lib::ip::RouterId;
use bird_lib::list::NumberOrBytesRef::{Bytes, Number};
use bird_lib::list::{CompactVec, NumberOrBytes, SharedBytes, SharedList};
pub use bird_lib::list::NumberOrBytesRef;
use bird_lib::digits::push_num;
use bird_lib::{Btime, IpAddr, Scope};
use hashbrown::DefaultHashBuilder;
use smallvec::SmallVec;
use std::any::Any;
use std::cell::{Cell, Ref, RefCell};
use std::cmp::Ordering;
use std::fmt::Write;
use std::hash::{BuildHasher, Hash, Hasher};
use std::rc::{Rc, Weak};

/// Attribute data: byte string, or a sequence of big endian 32-bit words for
/// sets and paths.
pub type Adata = SharedBytes;

/// Route source (`RTS_*`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
#[repr(u8)]
pub enum Rts {
    None = 0,
    Static = 1,
    Inherit = 2,
    Device = 3,
    StaticDevice = 4,
    Redirect = 5,
    Rip = 6,
    Ospf = 7,
    OspfIa = 8,
    OspfExt1 = 9,
    OspfExt2 = 10,
    Bgp = 11,
    Pipe = 12,
    Babel = 13,
    Rpki = 14,
    Perf = 15,
    L3vpn = 16,
    Aggregated = 17,
    Radv = 18,
    Bridge = 19,
    Evpn = 20,
    // Not in BIRD 2.20, whose later sources get the next numbers
    Ldp = 64,
    Rsvp = 65,
    Sr = 66,
    Srv6 = 67,
    Indirect = 68,
}

impl Rts {
    /// Name in `show route all` (`rta_src_names`).
    pub fn name(self) -> &'static str {
        match self {
            Rts::None => "",
            Rts::Static => "static",
            Rts::Inherit => "inherit",
            Rts::Device => "device",
            Rts::StaticDevice => "static-device",
            Rts::Redirect => "redirect",
            Rts::Rip => "RIP",
            Rts::Ospf => "OSPF",
            Rts::OspfIa => "OSPF-IA",
            Rts::OspfExt1 => "OSPF-E1",
            Rts::OspfExt2 => "OSPF-E2",
            Rts::Bgp => "BGP",
            Rts::Pipe => "pipe",
            Rts::Babel => "Babel",
            Rts::Rpki => "RPKI",
            Rts::Perf => "Perf",
            Rts::L3vpn => "L3VPN",
            Rts::Aggregated => "aggregated",
            Rts::Radv => "RAdv",
            Rts::Bridge => "bridge",
            Rts::Evpn => "EVPN",
            Rts::Ldp => "LDP",
            Rts::Rsvp => "RSVP",
            Rts::Sr => "SR",
            Rts::Srv6 => "SRv6",
            Rts::Indirect => "indirect",
        }
    }
    /// Label switched paths to routers. Their protocols follow routes of an IGP, so they must
    /// not follow each other, and an IGP must not announce them.
    pub fn is_path(self) -> bool {
        matches!(self, Rts::Ldp | Rts::Rsvp | Rts::Sr)
    }
}

/// Route destination (`RTD_*`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord, Default)]
#[repr(u8)]
pub enum Rtd {
    #[default]
    None = 0,
    Unicast = 1,
    Blackhole = 2,
    Unreachable = 3,
    Prohibit = 4,
}

impl Rtd {
    /// `rta_dest_names`
    pub fn name(self) -> &'static str {
        ["", "unicast", "blackhole", "unreachable", "prohibited"][self as usize]
    }
}

pub const IGP_METRIC_UNKNOWN: u32 = 0x8000_0000;

/// One next hop of a route.
#[derive(Clone, Debug)]
pub struct Nexthop {
    /// `IpAddr::NONE` for direct delivery to the interface.
    pub gw: IpAddr,
    pub iface: Option<Rc<Iface>>,
    /// `RNF_ONLINK`
    pub onlink: bool,
    /// Weight minus one.
    pub weight: u8,
    /// Number of labels before a hostentry was applied.
    pub labels_orig: u8,
    /// The downstream LSR advertised implicit null for this hop's FEC.
    pub implicit_null: bool,
    pub labels: SmallVec<[u32; 2]>,
}

impl Default for Nexthop {
    fn default() -> Self {
        Nexthop {
            gw: IpAddr::NONE,
            iface: None,
            onlink: false,
            weight: 0,
            labels_orig: 0,
            implicit_null: false,
            labels: SmallVec::new(),
        }
    }
}

impl Nexthop {
    /// Equality ignoring label provenance (`nexthop_equal`).
    pub fn equal(&self, o: &Nexthop) -> bool {
        self.gw == o.gw
            && same_iface(self.iface.as_ref(), o.iface.as_ref())
            && self.onlink == o.onlink
            && self.weight == o.weight
            && self.labels == o.labels
    }
}
impl PartialEq for Nexthop {
    fn eq(&self, o: &Nexthop) -> bool {
        self.equal(o) && self.labels_orig == o.labels_orig && self.implicit_null == o.implicit_null
    }
}
impl Eq for Nexthop {}

impl Hash for Nexthop {
    fn hash<H: Hasher>(&self, h: &mut H) {
        self.gw.hash(h);
        let marks = (self.implicit_null as u64) << 17
            | (self.onlink as u64) << 16
            | (self.weight as u64) << 8
            | self.labels_orig as u64;
        h.write_u64(marks << 32 | self.labels.len() as u64);
        self.labels.iter().for_each(|l| h.write_u32(*l));
        self.iface.as_ref().map(Rc::as_ptr).hash(h);
    }
}

/// Canonical order of next hops (`nexthop_compare_node`): by weight and number
/// of labels, highest first, then by the other fields.
pub fn nexthop_cmp(x: &Nexthop, y: &Nexthop) -> Ordering {
    let index = |n: &Nexthop| n.iface.as_ref().map_or(0, |i| i.index.get());
    (y.weight.cmp(&x.weight))
        .then_with(|| x.gw.cmp(&y.gw))
        .then_with(|| y.labels.len().cmp(&x.labels.len()))
        .then_with(|| y.labels.cmp(&x.labels))
        .then_with(|| index(x).cmp(&index(y)))
        .then_with(|| x.onlink.cmp(&y.onlink))
}
/// Are next hops in the canonical order without duplicates
/// (`nexthop_is_sorted`)?
pub fn nexthop_is_sorted(x: &[Nexthop]) -> bool {
    x.windows(2).all(|w| nexthop_cmp(&w[0], &w[1]) == Ordering::Less)
}
/// `nexthop_equal` for whole lists.
pub fn nexthops_equal(x: &[Nexthop], y: &[Nexthop]) -> bool {
    x.len() == y.len() && x.iter().zip(y).all(|(a, b)| a.equal(b))
}

/// Next hops of a route; never empty for `Rtd::Unicast`.
pub type Nexthops = SharedList<Nexthop>;

/// Merge two sorted multipath next hops, dropping duplicates, up to `max`
/// entries (`nexthop_merge`).
pub fn nexthop_merge(x: &[Nexthop], y: &[Nexthop], max: usize) -> Nexthops {
    let (mut x, mut y) = (x.iter().peekable(), y.iter().peekable());
    let next = || {
        let order = match (x.peek(), y.peek()) {
            (Some(a), Some(b)) => nexthop_cmp(a, b),
            (Some(_), None) => Ordering::Less,
            (None, _) => Ordering::Greater,
        };
        match order {
            Ordering::Less => x.next(),
            Ordering::Greater => y.next(),
            Ordering::Equal => {
                y.next();
                x.next()
            }
        }
    };
    std::iter::from_fn(next).take(max).cloned().collect()
}
/// Sort to the canonical order and drop duplicates (`nexthop_sort`).
pub fn nexthop_sort(x: &mut Nexthops) {
    if nexthop_is_sorted(x) {
        return;
    }
    x.modify(|v| {
        v.sort_by(nexthop_cmp);
        v.dedup_by(|a, b| nexthop_cmp(a, b) == Ordering::Equal);
    });
}
/// Sorted list of next hops, of which equal ones are there once. It is much cheaper than to
/// insert one after another.
pub fn nexthops_of(hops: impl IntoIterator<Item = Nexthop>) -> Nexthops {
    let mut list = Nexthops::from_iter(hops);
    nexthop_sort(&mut list);
    list
}
/// Insert to a sorted list unless present (`nexthop_insert`).
pub fn nexthop_insert(x: &mut Nexthops, n: Nexthop) {
    if let Err(i) = x.binary_search_by(|a| nexthop_cmp(a, &n)) {
        x.insert(i, n);
    }
}

/// Attribute code: `EA_CODE(protocol, id)`, or [`EA_CUSTOM_BIT`] with the index
/// of a custom attribute.
pub type EaCode = u16;
pub const EA_CUSTOM_BIT: u16 = 0x8000;
pub const fn ea_code(proto: ProtoClassId, id: u8) -> EaCode {
    (proto as u16) << 8 | id as u16
}
pub const fn ea_id(code: EaCode) -> u8 {
    code as u8
}

pub const EA_GEN_IGP_METRIC: EaCode = ea_code(ProtoClassId::None, 0);
pub const EA_MPLS_LABEL: EaCode = ea_code(ProtoClassId::None, 1);
pub const EA_MPLS_POLICY: EaCode = ea_code(ProtoClassId::None, 2);
/// The route metric `RTAX_MTU` of Linux, whose number is 2.
pub const EA_KRT_MTU: EaCode = ea_code(ProtoClassId::Kernel, 0x22);
pub const EA_BGP_ORIGIN: EaCode = ea_code(ProtoClassId::Bgp, 1);
pub const EA_BGP_COMMUNITY: EaCode = ea_code(ProtoClassId::Bgp, 8);
/// Frozen input session, contributing sessions and the unique reflection path
/// of an aggregate. Local metadata only, never sent as BGP attributes.
pub const EA_BGP_INPUT: EaCode = ea_code(ProtoClassId::Aggregator, 1);
pub const EA_AGG_INPUTS: EaCode = ea_code(ProtoClassId::Aggregator, 2);
pub const EA_AGG_REFLECTION: EaCode = ea_code(ProtoClassId::Aggregator, 3);
const EA_RECEIVED_MED: EaCode = ea_code(ProtoClassId::Aggregator, 4);
/// The two low bits of the input flags carry the received ORIGIN.
pub const INPUT_ORIGIN: u8 = 3;
pub const INPUT_INTERNAL: u8 = 4;
pub const INPUT_RR_CLIENT: u8 = 8;
pub const INPUT_RR_CHANGED: u8 = 16;
/// Long-lived stale BGP route (RFC 9494).
pub const COMM_LLGR_STALE: u32 = 0xffff_0006;
/// Tables choose receivers of VPN routes by it.
pub const EA_BGP_EXT_COMMUNITY: EaCode = ea_code(ProtoClassId::Bgp, 16);
pub const EA_MPLS_CLASS: EaCode = ea_code(ProtoClassId::None, 3);
pub const EA_ASPA_PROVIDERS: EaCode = ea_code(ProtoClassId::None, 4);
pub const EA_EVPN_ESI: EaCode = ea_code(ProtoClassId::None, 5);
/// Not in BIRD 2.20. The filter attribute `damping`; a route with the value
/// `false` is exempt from route damping.
pub const EA_DAMPING: EaCode = ea_code(ProtoClassId::None, 6);
/// Not in BIRD 2.20. The filter attribute `evpn_gateway`: gateway address of an EVPN
/// IP prefix route, its overlay index (RFC 9136 3.2).
pub const EA_EVPN_GATEWAY: EaCode = ea_code(ProtoClassId::None, 7);

/// Labels received or sent by BGP with a network, shown as `BGP.mpls_label_stack`. The
/// code is not among those of BGP, as all of them may be received.
pub const EA_BGP_LABEL_STACK: EaCode = ea_code(ProtoClassId::None, 8);

/// Private validation inputs, saved only before a filter changes them.
pub(crate) const EA_FLOW_FIRST_AS: EaCode = ea_code(ProtoClassId::None, 9);
pub(crate) const EA_FLOW_LOCAL: EaCode = ea_code(ProtoClassId::None, 10);
pub(crate) const EA_FLOW_ORIGINATOR: EaCode = ea_code(ProtoClassId::None, 11);
const EA_PROPAGATION: EaCode = ea_code(ProtoClassId::None, 12);
const EA_RECEIVED_OTC: EaCode = ea_code(ProtoClassId::None, 13);
const EA_OTC_CONFED: EaCode = ea_code(ProtoClassId::None, 14);
/// Pairs of originating confederation ID and local or observed member AS.
pub const EA_OTC_MEMBERS: EaCode = ea_code(ProtoClassId::None, 15);
/// The next hop sent by BGP and its effects on other attributes, kept only
/// in the private export table when they differ from the filter's result.
pub const EA_BGP_SENT_NEXT_HOP: EaCode = ea_code(ProtoClassId::None, 16);

/// Segments of SRv6 to which packets are sent, and what to do with packets for a local
/// segment.
pub const EA_SEG6: EaCode = ea_code(ProtoClassId::None, 64);
pub const EA_SEG6_LOCAL: EaCode = ea_code(ProtoClassId::None, 65);

/// Attributes of the core available in filters.
pub const CORE_ATTRS: &[AttrDef] = &[
    AttrDef::new("igp_metric", EaType::Int, Ty::Int, EA_GEN_IGP_METRIC),
    AttrDef::new("mpls_label", EaType::Int, Ty::Int, EA_MPLS_LABEL),
    AttrDef::new("mpls_policy", EaType::Int, Ty::EnumMplsPolicy, EA_MPLS_POLICY),
    AttrDef::new("mpls_class", EaType::Int, Ty::Int, EA_MPLS_CLASS),
    AttrDef::new("aspa_providers", EaType::IntSet, Ty::Clist, EA_ASPA_PROVIDERS),
    AttrDef::new("evpn_esi", EaType::Opaque, Ty::Bytestring, EA_EVPN_ESI),
    AttrDef::new("evpn_gateway", EaType::IpAddress, Ty::Ip, EA_EVPN_GATEWAY),
    AttrDef::new("damping", EaType::Bitfield, Ty::Bool, EA_DAMPING).bit(0),
];

/// Attributes of interfaces (`EA_IFACE_*`), stored in [`Iface::attrs`].
pub const EA_IFACE_TYPE: EaCode = ea_code(ProtoClassId::Device, 0);
pub const EA_IFACE_BRIDGE_VLAN_FILTERING: EaCode = ea_code(ProtoClassId::Device, 1);
pub const EA_IFACE_VXLAN_ID: EaCode = ea_code(ProtoClassId::Device, 2);
pub const EA_IFACE_VXLAN_LEARNING: EaCode = ea_code(ProtoClassId::Device, 3);
pub const EA_IFACE_VXLAN_IP_ADDR: EaCode = ea_code(ProtoClassId::Device, 4);
/// VLAN of untagged frames received by new ports of a bridge, zero for none.
pub const EA_IFACE_BRIDGE_PVID: EaCode = ea_code(ProtoClassId::Device, 5);
/// Values of `EA_IFACE_TYPE`.
pub const IF_TYPE_BRIDGE: u32 = 1;
pub const IF_TYPE_VXLAN: u32 = 2;

/// Attribute type, numerically equal to `EAF_TYPE_*`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[repr(u8)]
pub enum EaType {
    Int = 0x01,
    Opaque = 0x02,
    IpAddress = 0x04,
    RouterId = 0x05,
    AsPath = 0x06,
    MacAddress = 0x08,
    Bitfield = 0x09,
    IntSet = 0x0a,
    EcSet = 0x0e,
    LcSet = 0x12,
    Iface = 0x14,
    String = 0x16,
}

/// Value of an attribute: a number, or data of variable length.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct EaVal(NumberOrBytes);

impl From<u32> for EaVal {
    #[inline]
    fn from(v: u32) -> EaVal {
        EaVal(v.into())
    }
}
impl From<Adata> for EaVal {
    #[inline]
    fn from(d: Adata) -> EaVal {
        EaVal(d.into())
    }
}
impl EaVal {
    #[inline]
    pub fn get(&self) -> NumberOrBytesRef<'_> {
        self.0.get()
    }
    /// Number, zero for data.
    #[inline]
    pub fn int(&self) -> u32 {
        match self.get() {
            Number(v) => v,
            Bytes(_) => 0,
        }
    }
    /// Data, empty for a number.
    #[inline]
    pub fn data(&self) -> &[u8] {
        match self.get() {
            Bytes(d) => d,
            Number(_) => &[],
        }
    }
    #[inline]
    pub fn adata(&self) -> Option<&Adata> {
        match self.get() {
            Bytes(d) => Some(d),
            Number(_) => None,
        }
    }
    /// Address stored in an `IpAddress` attribute, the first one if there are more
    /// (a BGP next hop may have a link-local address too).
    pub fn ip(&self) -> IpAddr {
        self.data().first_chunk().map_or(IpAddr::NONE, |b| IpAddr::from_octets(*b))
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Eattr {
    pub id: EaCode,
    /// Protocol dependent flags.
    pub flags: u8,
    pub ty: EaType,
    /// The attribute has originated locally.
    pub originated: bool,
    /// Modified and not cached yet, e.g. in an export filter.
    pub fresh: bool,
    /// Explicitly undefined.
    pub undef: bool,
    pub val: EaVal,
}

/// Everything is written at once, as blocks of attributes are hashed for every
/// route which is modified by a filter.
impl Hash for Eattr {
    fn hash<H: Hasher>(&self, h: &mut H) {
        let marks = self.originated as u64 | (self.fresh as u64) << 1 | (self.undef as u64) << 2;
        // Types are less than 32.
        let head = marks << 61 | (self.ty as u64) << 56 | (self.flags as u64) << 48 | (self.id as u64) << 32;
        match self.val.get() {
            Number(v) => h.write_u64(head | v as u64),
            Bytes(d) => {
                h.write_u64(head | d.len() as u64);
                h.write(d);
            }
        }
    }
}

impl Eattr {
    pub fn new(id: EaCode, flags: u8, ty: EaType, val: EaVal) -> Eattr {
        Eattr { id, flags, ty, originated: false, fresh: false, undef: false, val }
    }
    pub fn int(id: EaCode, flags: u8, ty: EaType, val: u32) -> Eattr {
        Eattr::new(id, flags, ty, val.into())
    }
    pub fn data(id: EaCode, flags: u8, ty: EaType, val: &[u8]) -> Eattr {
        Eattr::new(id, flags, ty, Adata::from(val).into())
    }
}

/// Extended attributes sorted by code, at most one of each code.
#[derive(PartialEq, Eq, Hash, Debug, Default)]
pub struct EaList(CompactVec<Eattr>);
const _: () = assert!(size_of::<Eattr>() == 16);

/// Copies are made for changes, so they have space for more attributes.
impl Clone for EaList {
    fn clone(&self) -> EaList {
        let mut l = EaList::new();
        if !self.0.is_empty() {
            l.clone_from(self);
        }
        l
    }
    fn clone_from(&mut self, from: &EaList) {
        self.0.copy_from(&from.0, 3)
    }
}

impl EaList {
    pub const fn new() -> EaList {
        EaList(CompactVec::new())
    }
    /// List to which about that many attributes will be added.
    pub fn with_capacity(count: usize) -> EaList {
        let mut v = CompactVec::new();
        v.reserve_exact(count);
        EaList(v)
    }
    #[inline]
    pub(crate) fn prefetch(&self) {
        self.0.prefetch();
    }
    #[inline]
    pub(crate) fn prefetch_values(&self) {
        self.iter().filter_map(|a| a.val.adata()).for_each(|d| d.prefetch());
    }
    /// Defined attribute (`ea_find`).
    #[inline]
    pub fn find(&self, id: EaCode) -> Option<&Eattr> {
        self.find_any(id).filter(|a| !a.undef)
    }
    /// Attribute including explicitly undefined ones (`EA_ALLOW_UNDEF`).
    #[inline]
    pub fn find_any(&self, id: EaCode) -> Option<&Eattr> {
        // There are just a few of them.
        self.0.iter().find(|a| a.id >= id).filter(|a| a.id == id)
    }
    #[inline]
    pub fn get_int(&self, id: EaCode, def: u32) -> u32 {
        self.find(id).map_or(def, |a| a.val.int())
    }
    #[inline]
    pub fn get_data(&self, id: EaCode) -> Option<&Adata> {
        self.find(id).and_then(|a| a.val.adata())
    }
    /// Add or replace. A new value of an existing attribute does not change the
    /// information whether the attribute has originated locally.
    pub fn set(&mut self, mut a: Eattr) {
        // Attributes from outside usually come in this order.
        if self.0.last().is_none_or(|last| last.id < a.id) {
            return self.0.push(a);
        }
        let place = self.0.iter_mut().enumerate().find(|(_, x)| x.id >= a.id);
        match place {
            Some((_, old)) if old.id == a.id => {
                a.originated = old.originated;
                *old = a;
            }
            Some((i, _)) => self.0.insert(i, a),
            None => self.0.push(a),
        }
    }
    pub fn set_int(&mut self, id: EaCode, flags: u8, ty: EaType, val: u32) {
        self.set(Eattr::int(id, flags, ty, val))
    }
    pub fn set_data(&mut self, id: EaCode, flags: u8, ty: EaType, val: &[u8]) {
        self.set(Eattr::data(id, flags, ty, val))
    }
    /// Remove altogether.
    pub fn remove(&mut self, id: EaCode) -> Option<Eattr> {
        self.0.binary_search_by_key(&id, |a| a.id).ok().map(|i| self.0.remove(i))
    }
    /// Mark as explicitly undefined (`ea_unset_attr`).
    pub fn unset(&mut self, id: EaCode, local: bool) {
        let mut a = Eattr::int(id, 0, EaType::Int, 0);
        (a.undef, a.fresh, a.originated) = (true, local, local);
        self.set(a);
    }
    pub fn iter(&self) -> std::slice::Iter<'_, Eattr> {
        self.0.iter()
    }
    /// Defined attributes with codes from `first`, at most `count` codes
    /// (`ea_walk`).
    pub fn range(&self, first: EaCode, count: u16) -> impl Iterator<Item = &Eattr> {
        let start = self.0.partition_point(|a| a.id < first);
        self.0[start..].iter().take_while(move |a| a.id - first < count).filter(|a| !a.undef)
    }
    /// Form kept in tables: without undefined attributes and temporary marks
    /// (`ea_normalize`).
    pub fn normalize(&mut self) {
        let mut has_undefined = false;
        for a in self.0.iter_mut() {
            a.fresh = false;
            has_undefined |= a.undef;
        }
        if has_undefined {
            self.0.retain(|a| !a.undef);
        }
    }
    #[inline]
    pub fn is_normal(&self) -> bool {
        self.0.iter().all(|a| !a.undef && !a.fresh)
    }
    /// Modify attributes in place; identifiers must not be changed.
    pub fn iter_mut(&mut self) -> std::slice::IterMut<'_, Eattr> {
        self.0.iter_mut()
    }
    pub fn retain(&mut self, f: impl FnMut(&Eattr) -> bool) {
        self.0.retain(f)
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
}

/// Block of route attributes.
///
/// Blocks in tables are shared and interned by [`Core::rta_lookup`], so equal
/// interned blocks are identical pointers. To change attributes, get a private
/// copy by [`Rta::make_mut`].
#[derive(Debug)]
pub struct Rta {
    pub eattrs: EaList,
    pub hostentry: Option<Rc<HostEntry>>,
    /// Advertising router.
    pub from: IpAddr,
    /// IGP metric to the next hop, for IBGP routes.
    pub igp_metric: u32,
    pub source: Rts,
    pub scope: Scope,
    pub dest: Rtd,
    /// Resolution or label processing failed. An explicit unreachable
    /// destination is a policy choice. Channel eligibility lives on the Rte.
    pub resolution_failed: bool,
    /// The original stack is for the remote endpoint, so forwarding
    /// through another router needs an outer transport label.
    pub requires_transport: bool,
    pub pref: u16,
    pub nh: Nexthops,
    #[doc(hidden)]
    pub mark: CacheMark,
}

impl Rta {
    pub fn new(source: Rts, scope: Scope, dest: Rtd) -> Rta {
        Rta {
            eattrs: EaList::new(),
            hostentry: None,
            from: IpAddr::NONE,
            igp_metric: 0,
            source,
            scope,
            dest,
            resolution_failed: false,
            requires_transport: false,
            pref: 0,
            nh: Nexthops::new(),
            mark: CacheMark::default(),
        }
    }
    /// The caller has replaced the recursive forwarding decision.
    pub fn clear_resolution(&mut self) {
        self.hostentry = None;
        self.resolution_failed = false;
        self.requires_transport = false;
    }
    /// Session and aggregate input records survive L3VPN conversion even
    /// when policy removes the received ORIGIN and communities.
    pub fn is_from_bgp_neighbor(&self) -> bool {
        self.eattrs.iter().filter(|a| !a.undef).any(|a| match a.id {
            EA_BGP_INPUT | EA_AGG_INPUTS => true,
            EA_BGP_ORIGIN | EA_BGP_COMMUNITY => !a.originated,
            _ => false,
        })
    }
    /// Route which only says that packets have to be dropped when there is no more specific
    /// one, see [`Rta::is_discard`].
    pub fn new_discard(source: Rts) -> Rta {
        Rta::new(source, Scope::Host, Rtd::Unreachable)
    }
    /// It is a rule for forwarding on this host and not a path to the network, so it is exported
    /// just to other tables and to the kernel.
    pub fn is_discard(&self) -> bool {
        self.dest == Rtd::Unreachable
            && self.scope == Scope::Host
            && (!self.resolution_failed || self.source == Rts::L3vpn)
    }
    pub(crate) fn is_vpn_protection(&self) -> bool {
        self.source == Rts::L3vpn && self.resolution_failed && self.is_discard()
    }
    /// A missing service path must not fall through to a less specific route.
    pub fn protect_vpn(&mut self) {
        self.clear_resolution();
        self.resolution_failed = true;
        self.scope = Scope::Host;
        self.dest = Rtd::Unreachable;
        self.nh.clear();
    }
    pub fn is_reachable(&self) -> bool {
        self.dest == Rtd::Unicast
    }
    /// First next hop.
    pub fn nexthop(&self) -> Option<&Nexthop> {
        self.nh.first()
    }

    /// Attributes for modification. They are copied when they are shared or interned.
    #[inline]
    pub fn make_mut(a: &mut Rc<Rta>) -> &mut Rta {
        if Rc::get_mut(a).is_none() {
            *a = a.private_copy();
        }
        Rc::make_mut(a)
    }
    fn private_copy(&self) -> Rc<Rta> {
        let mut copy = SPARE.take().unwrap_or_else(|| Rc::new(Rta::new(self.source, self.scope, self.dest)));
        Rc::make_mut(&mut copy).clone_from(self);
        copy
    }
    /// Keep a private block which is not needed anymore for the next copy.
    fn recycle(mut a: Rc<Rta>) {
        if let Some(r) = Rc::get_mut(&mut a) {
            r.eattrs.0.clear();
            (r.hostentry, r.nh) = (None, Nexthops::new());
            SPARE.set(Some(a));
        }
    }
}
thread_local! {
    /// See [`Rta::recycle`]. A filter needs a copy for nearly every route, and usually
    /// it is the same as those of other routes at the end.
    static SPARE: Cell<Option<Rc<Rta>>> = const { Cell::new(None) };
}

impl Clone for Rta {
    fn clone(&self) -> Rta {
        let mut a = Rta::new(self.source, self.scope, self.dest);
        a.clone_from(self);
        a
    }
    fn clone_from(&mut self, from: &Rta) {
        self.eattrs.clone_from(&from.eattrs);
        self.hostentry.clone_from(&from.hostentry);
        self.nh.clone_from(&from.nh);
        (self.source, self.scope, self.dest) = (from.source, from.scope, from.dest);
        self.resolution_failed = from.resolution_failed;
        self.requires_transport = from.requires_transport;
        (self.pref, self.igp_metric, self.from) = (from.pref, from.igp_metric, from.from);
        self.mark.set(0);
    }
}

impl PartialEq for Rta {
    fn eq(&self, o: &Rta) -> bool {
        self.source == o.source
            && self.scope == o.scope
            && self.dest == o.dest
            && self.resolution_failed == o.resolution_failed
            && self.requires_transport == o.requires_transport
            && self.pref == o.pref
            && self.igp_metric == o.igp_metric
            && self.from == o.from
            && self.nh == o.nh
            && match (&self.hostentry, &o.hostentry) {
                (Some(a), Some(b)) => Rc::ptr_eq(a, b),
                (None, None) => true,
                _ => false,
            }
            && self.eattrs == o.eattrs
    }
}
impl Eq for Rta {}

/// Consistent with `Eq`: objects compared by identity are hashed by address.
impl Hash for Rta {
    fn hash<H: Hasher>(&self, h: &mut H) {
        let kind = (self.source as u64) << 16 | (self.scope as u64) << 8 | self.dest as u64;
        h.write_u64(kind << 40 ^ (self.pref as u64) << 32 ^ self.igp_metric as u64);
        self.resolution_failed.hash(h);
        self.requires_transport.hash(h);
        self.from.hash(h);
        self.hostentry.as_ref().map(Rc::as_ptr).hash(h);
        self.nh.hash(h);
        self.eattrs.hash(h);
    }
}

thread_local! {
    /// Hashes of interned blocks which were dropped.
    static DROPPED: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
}
/// The hash of an interned block, zero for others. It tells the cache about the end
/// of the block, whose memory is kept by the weak reference in the cache.
#[derive(Default)]
pub struct CacheMark(Cell<u64>);
impl CacheMark {
    fn set(&self, hash: u64) {
        let old = self.0.replace(hash);
        if old != 0 {
            // There is no thread-local data only when the thread ends.
            let _ = DROPPED.try_with(|d| d.borrow_mut().push(old));
        }
    }
}
impl Drop for CacheMark {
    fn drop(&mut self) {
        self.set(0);
    }
}
impl std::fmt::Debug for CacheMark {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.get() == 0 { "-" } else { "interned" })
    }
}

/// Interned attribute blocks.
///
/// Blocks are held weakly. Dead items are removed soon after their end by means of
/// [`CacheMark`]. To be sure that none is left over, the whole cache is examined when it
/// has doubled since the last time and occasionally after a cleanup of tables.
#[derive(Default)]
pub struct RtaCache {
    pub(crate) table: index::AttrIndex,
    /// Number of entries which triggers the next removal of dead ones.
    pub(crate) sweep_at: usize,
    hasher: DefaultHashBuilder,
    last_sweep: Btime,
    /// Some of the latest lists of next hops. There are few different ones as a rule,
    /// so blocks share them.
    nexthops: [Nexthops; 16],
    /// The last result.
    last: Weak<Rta>,
}

/// The cache is not swept below this size.
const RTA_CACHE_MIN: usize = 256;
/// Time between removals of dead items not caused by insertions.
const RTA_SWEEP_PERIOD: Btime = Btime::secs(60);

impl RtaCache {
    /// Forget blocks which are dropped already.
    fn remove_dropped(&mut self) {
        DROPPED.with_borrow_mut(|list| {
            for hash in list.drain(..) {
                self.table.remove(hash, |a| a.strong_count() == 0);
            }
            // Millions of them are dropped with a table.
            list.shrink_to(1024);
        });
    }
    fn hash(&self, a: &Rta) -> u64 {
        self.hasher.hash_one(a).max(1)
    }
    /// The next route has often the same attributes as the one before it.
    fn same_as_last(&self, a: &Rta) -> Option<Rc<Rta>> {
        self.last.upgrade().filter(|last| **last == *a)
    }
    /// Shared block equal to `a`, or `a` itself, which becomes shared.
    fn lookup(&mut self, a: Rc<Rta>) -> Rc<Rta> {
        if let Some(found) = self.same_as_last(&a) {
            Rta::recycle(a);
            return found;
        }
        self.lookup_with(self.hash(&a), a)
    }
    fn lookup_with(&mut self, hash: u64, a: Rc<Rta>) -> Rc<Rta> {
        match self.find(hash, &a) {
            Some(found) => {
                Rta::recycle(a);
                found
            }
            None => self.add(hash, a),
        }
    }
    fn intern(&mut self, a: Rta) -> Rc<Rta> {
        if let Some(found) = self.same_as_last(&a) {
            return found;
        }
        let hash = self.hash(&a);
        self.find(hash, &a).unwrap_or_else(|| self.add(hash, Rc::new(a)))
    }
    fn find(&mut self, hash: u64, a: &Rta) -> Option<Rc<Rta>> {
        let is_same = |e: &Weak<Rta>| e.upgrade().is_some_and(|x| *x == *a);
        self.last = self.table.find(hash, is_same)?.clone();
        self.last.upgrade()
    }
    fn add(&mut self, hash: u64, mut a: Rc<Rta>) -> Rc<Rta> {
        if DROPPED.with_borrow(|d| d.len()) >= 64 {
            self.remove_dropped();
        }
        if self.table.len() >= self.sweep_at.max(RTA_CACHE_MIN) {
            self.sweep();
        }
        // It may stay for a long time.
        if let Some(a) = Rc::get_mut(&mut a) {
            a.eattrs.0.shrink_to_fit();
            let known = &mut self.nexthops[self.hasher.hash_one(&a.nh) as usize % 16];
            if *known == a.nh {
                a.nh = known.clone();
            } else {
                *known = a.nh.clone();
            }
        }
        a.mark.set(hash);
        self.last = Rc::downgrade(&a);
        self.table.insert(hash, self.last.clone());
        a
    }
    fn sweep(&mut self) {
        self.table.sweep();
        self.sweep_at = 2 * self.table.len();
    }
    /// Number of blocks, some of which may be unused already.
    pub fn len(&self) -> usize {
        self.table.len()
    }
    pub fn is_empty(&self) -> bool {
        self.table.len() == 0
    }
    /// Approximate size for `show memory`.
    pub fn mem_size(&self) -> usize {
        self.table.mem_size() + self.table.iter().filter_map(|e| e.upgrade()).map(|a| a.mem_size()).sum::<usize>()
    }
}

impl Rta {
    fn mem_size(&self) -> usize {
        let data: usize = self.eattrs.iter().map(|e| e.val.data().len()).sum();
        std::mem::size_of::<Rta>() + self.eattrs.0.capacity() * std::mem::size_of::<Eattr>() + data
    }
}

/// Origin of a route: a protocol and its private identifier, such as a BGP
/// path identifier.
pub struct RteSrc {
    pub proto: ProtoId,
    pub class: &'static crate::proto::ProtoClass,
    pub private_id: u64,
    /// Unique among existing sources.
    pub global_id: u32,
    /// Object published by the protocol for class-level hooks such as
    /// `rte_better`, which have no access to the instance. See
    /// [`Core::rt_publish_info`].
    pub info: RefCell<Option<Rc<dyn Any>>>,
    /// Name of the protocol, kept for messages about routes outliving it.
    pub proto_name: RefCell<Rc<str>>,
}

impl RteSrc {
    // The same prefix can be received on several SAFIs in one table. Use the
    // reserved octet between AFI and SAFI to distinguish path zero from no ID.
    const ADD_PATH: u64 = 1 << 40;

    pub fn bgp_source_key(afi: u16, safi: u8, path_id: Option<u32>) -> u64 {
        let family = (u64::from(afi) << 48) | (u64::from(safi) << 32);
        family | path_id.map_or(0, |id| Self::ADD_PATH | u64::from(id))
    }

    /// Original BGP family, even after a route has passed through a pipe.
    pub fn bgp_family(&self) -> Option<(u16, u8)> {
        let afi = (self.private_id >> 48) as u16;
        (self.class.id == ProtoClassId::Bgp && afi != 0).then_some((afi, (self.private_id >> 32) as u8))
    }

    /// IP tables can contain labelled and multicast paths as well. Only
    /// unicast BGP inputs and routes with no known SAFI use OTC here.
    pub fn uses_unicast_otc(&self) -> bool {
        self.bgp_family().is_none_or(|(afi, safi)| matches!(afi, 1 | 2) && safi == 1)
    }

    /// Identifier carried by a received NLRI, including an explicit zero.
    pub fn bgp_path_id(&self) -> Option<u32> {
        (self.class.id == ProtoClassId::Bgp && self.private_id & Self::ADD_PATH != 0)
            .then_some(self.private_id as u32)
    }

    /// Keep the internal family and encoding out of the CLI's source column.
    pub(crate) fn source_number(class: ProtoClassId, key: u64) -> u64 {
        if class == ProtoClassId::Bgp {
            u64::from(key as u32)
        } else {
            key
        }
    }

    pub(crate) fn local_id(&self) -> u64 {
        Self::source_number(self.class.id, self.private_id)
    }

    /// Published object of a known type.
    pub fn info<T: 'static>(&self) -> Option<Rc<T>> {
        self.info.borrow().clone()?.downcast().ok()
    }
    /// The same for a short use.
    #[inline]
    pub fn info_ref<T: 'static>(&self) -> Option<Ref<'_, T>> {
        Ref::filter_map(self.info.borrow(), |i| i.as_ref()?.downcast_ref()).ok()
    }
}
impl std::fmt::Debug for RteSrc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.proto_name.borrow(), self.local_id())
    }
}

#[derive(Default)]
pub struct SrcTable {
    pub(crate) by_key: hashbrown::HashMap<(ProtoId, u64), Rc<RteSrc>>,
    /// Private identifiers of sources of each protocol
    by_proto: hashbrown::HashMap<ProtoId, Vec<u64>>,
    pub(crate) ids: bird_lib::bits::Hmap,
    /// Number of sources left by the last cleanup.
    kept: usize,
}
/// So many sources are kept without a search for those which nobody uses.
const FEW_SOURCES: usize = 4096;

impl SrcTable {
    /// A neighbor may use, or just withdraw, ever new path identifiers while no table is
    /// pruned. A cleanup whenever the number has doubled costs little for each source.
    fn is_crowded(&self) -> bool {
        self.by_key.len() >= (2 * self.kept).max(FEW_SOURCES)
    }
    /// Drop sources which are not used by any route or protocol.
    fn drop_unused(&mut self) {
        let SrcTable { by_key, by_proto, ids, kept } = self;
        let mut losing = hashbrown::HashSet::new();
        by_key.retain(|_, s| {
            let used = Rc::strong_count(s) > 1;
            if !used {
                ids.clear(s.global_id);
                losing.insert(s.proto);
            }
            used
        });
        for pid in losing {
            let Some(list) = by_proto.get_mut(&pid) else { continue };
            list.retain(|id| by_key.contains_key(&(pid, *id)));
            if list.is_empty() {
                by_proto.remove(&pid);
            } else if crate::is_sparse(list.len(), list.capacity()) {
                list.shrink_to_fit();
            }
        }
        // Every route may have a source of its own, as those from a neighbor with add-path.
        if crate::is_sparse(by_key.len(), by_key.capacity()) {
            by_key.shrink_to_fit();
        }
        *kept = by_key.len();
    }
}

/// Custom attributes defined by `attribute`, by index in their code. They are
/// never removed: routes may keep an attribute whose definition is gone.
#[derive(Default)]
pub(crate) struct CustomAttrs {
    list: Vec<Rc<CustomAttr>>,
}
#[derive(Debug, PartialEq, Eq)]
pub struct CustomAttr {
    pub name: String,
    pub ty: EaType,
    pub code: EaCode,
}

impl CustomAttr {
    fn index(&self) -> usize {
        (self.code & !EA_CUSTOM_BIT) as usize
    }
}

/// Only new definitions belong to a candidate. Both reused codes and the
/// starting index for new codes depend on the existing registry, if any.
#[derive(Debug, Default)]
pub(crate) struct PendingAttrs {
    /// The first entry identifies its registry for as long as the registry lives.
    owner: Option<Weak<CustomAttr>>,
    added: SmallVec<[Rc<CustomAttr>; 2]>,
}

impl PendingAttrs {
    /// Reuse a published definition or reserve its number (`ca_lookup`).
    /// The parser rejects duplicate names before reserving them.
    pub(crate) fn reserve(&mut self, core: &Core, name: &str, ty: EaType) -> Option<Rc<CustomAttr>> {
        let current = core.custom_attrs();
        if let Some(first) = current.first() {
            self.owner.get_or_insert_with(|| Rc::downgrade(first));
            if let Some(a) = current.iter().find(|a| a.name == name && a.ty == ty) {
                return Some(a.clone());
            }
        }
        let index = current.len() + self.added.len();
        let id = u16::try_from(index).ok().filter(|i| *i < EA_CUSTOM_BIT)?;
        let a = Rc::new(CustomAttr { name: name.into(), ty, code: id | EA_CUSTOM_BIT });
        self.added.push(a.clone());
        Some(a)
    }

    /// A candidate may have been overtaken. Filters and grouping keys already
    /// contain the assigned codes, so any overlap must agree before comparison.
    pub(crate) fn check(&self, core: &Core) -> Result<(), String> {
        let current = core.custom_attrs();
        if self.owner.as_ref().is_some_and(|owner| Some(owner.as_ptr()) != current.first().map(Rc::as_ptr)) {
            return Err("Custom attributes belong to another instance, reparse the file".into());
        }
        let Some(first) = self.added.first() else { return Ok(()) };
        let Some(added) = current.get(first.index()..) else {
            return Err("Missing custom attribute definitions".into());
        };
        for (a, b) in self.added.iter().zip(added) {
            if a != b {
                return Err(format!("Stale number for custom attribute '{}', reparse the file", a.name));
            }
        }
        Ok(())
    }

    pub(crate) fn publish(&mut self, current: &mut CustomAttrs) {
        let Some(first) = self.added.first() else { return };
        let shared = current.list.len() - first.index();
        current.list.extend(std::mem::take(&mut self.added).into_iter().skip(shared));
        // Even a candidate parsed against an empty registry now depends on the
        // receiving registry. An earlier commit may have supplied its first entry.
        self.owner = current.list.first().map(Rc::downgrade);
    }
}

impl Core {
    /// Interned block equal to `a` (`rta_lookup`). Extended attributes are
    /// converted to the normal form.
    pub fn rta_lookup(&mut self, mut a: Rc<Rta>) -> Rc<Rta> {
        // Only the cache has weak references, and a block is separated from them
        // when it is going to be modified.
        if Rc::weak_count(&a) > 0 {
            return a;
        }
        if !a.eattrs.is_normal() {
            Rta::make_mut(&mut a).eattrs.normalize();
        }
        self.rtas.lookup(a)
    }
    /// [`Core::rta_lookup`] for attributes of several routes.
    pub(crate) fn rta_lookup_all(&mut self, routes: &mut [Option<Rte>]) {
        // Zero is for attributes which are shared already or equal to the previous ones.
        let mut hashes = [0; 32];
        debug_assert!(routes.len() <= hashes.len());
        let mut before: Option<&Rc<Rta>> = None;
        for (r, hash) in routes.iter_mut().zip(&mut hashes) {
            let Some(r) = r else { continue };
            if Rc::weak_count(&r.attrs) == 0 {
                if !r.attrs.eattrs.is_normal() {
                    Rta::make_mut(&mut r.attrs).eattrs.normalize();
                }
                if before.is_none_or(|b| **b != *r.attrs) {
                    *hash = self.rtas.hash(&r.attrs);
                }
            }
            before = Some(&r.attrs);
        }
        self.rtas.table.prefetch(&hashes[..routes.len()]);
        for (place, hash) in routes.iter_mut().zip(hashes) {
            let Some(mut r) = place.take() else { continue };
            r.attrs = if hash == 0 { self.rta_lookup(r.attrs) } else { self.rtas.lookup_with(hash, r.attrs) };
            *place = Some(r);
        }
    }
    /// [`Core::rta_lookup`] for attributes which are not shared yet. No memory is needed when
    /// they are the same as those of another route.
    pub fn rta_intern(&mut self, mut a: Rta) -> Rc<Rta> {
        if !a.eattrs.is_normal() {
            a.eattrs.normalize();
        }
        self.rtas.intern(a)
    }
    /// Find or create a route source (`rt_get_source`). Sources live as long as
    /// somebody holds them and are dropped by [`Core::rt_prune_sources`], or here when there
    /// are too many of them. A new source inherits the object published by the protocol.
    pub fn rt_get_source(&mut self, pid: ProtoId, private_id: u64) -> Rc<RteSrc> {
        if let Some(s) = self.rt_find_source(pid, private_id) {
            return s;
        }
        if self.srcs.is_crowded() {
            self.srcs.drop_unused();
        }
        let slot = &self.protos[pid];
        let info = slot.src_info.clone();
        // Zero is never used, so it may stand for no source.
        if self.srcs.ids.first_zero() == 0 {
            self.srcs.ids.set(0);
        }
        let global_id = self.srcs.ids.first_zero();
        self.srcs.ids.set(global_id);
        let src = Rc::new(RteSrc {
            proto: pid,
            class: slot.class,
            private_id,
            global_id,
            info: RefCell::new(info),
            proto_name: RefCell::new(slot.name.clone()),
        });
        self.srcs.by_key.insert((pid, private_id), src.clone());
        self.srcs.by_proto.entry(pid).or_default().push(private_id);
        src
    }
    pub fn rt_find_source(&self, pid: ProtoId, private_id: u64) -> Option<Rc<RteSrc>> {
        self.srcs.by_key.get(&(pid, private_id)).cloned()
    }
    /// Publish an object in all present and later sources of a protocol, see
    /// [`RteSrc::info`].
    pub fn rt_publish_info(&mut self, pid: ProtoId, info: Rc<dyn Any>) {
        self.protos[pid].src_info = Some(info.clone());
        // There may be thousands of other protocols which are reconfigured together.
        let SrcTable { by_key, by_proto, .. } = &self.srcs;
        let ids = by_proto.get(&pid).into_iter().flatten();
        for s in ids.filter_map(|id| by_key.get(&(pid, *id))) {
            s.info.replace(Some(info.clone()));
        }
    }
    /// Drop sources which are not used by any route or protocol. As it is called
    /// after a cleanup of a table, it also releases unused attribute blocks.
    pub fn rt_prune_sources(&mut self) {
        self.srcs.drop_unused();
        let now = self.now();
        self.rtas.remove_dropped();
        if self.rtas.table.is_sparse() || now - self.rtas.last_sweep >= RTA_SWEEP_PERIOD {
            self.rtas.last_sweep = now;
            self.rtas.sweep();
        }
    }
    /// Published custom attributes in order of their codes.
    pub fn custom_attrs(&self) -> &[Rc<CustomAttr>] {
        &self.custom_attrs.list
    }
    /// Find or immediately register a custom attribute. Returns `None` if
    /// there is no free number for a new definition.
    pub fn custom_attr(&mut self, name: &str, ty: EaType) -> Option<Rc<CustomAttr>> {
        let mut pending = PendingAttrs::default();
        let a = pending.reserve(self, name, ty)?;
        pending.publish(&mut self.custom_attrs);
        Some(a)
    }

    /// Lines describing a route for `show route all` (`rta_show`).
    pub fn rta_show(&self, cli: &crate::cli::CliRef, a: &Rta) {
        cli.msg_with(-1008, |out| {
            ["\tType: ", a.source.name(), " ", a.scope.text()].iter().for_each(|s| out.push_str(s));
            true
        });
        for e in shown_attrs(&a.eattrs) {
            cli.msg_with(-1012, |out| {
                out.push('\t');
                self.ea_show(e, out, "\n\t\t")
            });
        }
    }

    /// Append lines describing an attribute (`ea_show`), nothing for a hidden one.
    /// `newline` is written between lines. Returns `false` for a hidden attribute.
    fn ea_show(&self, e: &Eattr, out: &mut String, newline: &'static str) -> bool {
        let class = e.id >> 8;
        let start = out.len();
        let text = if e.id & EA_CUSTOM_BIT != 0 {
            match self.custom_attrs().get((e.id & !EA_CUSTOM_BIT) as usize) {
                Some(a) => AttrText::Name(a.name.to_string().into()),
                None => {
                    let _ = write!(out, "{class:02x}.");
                    AttrText::Unknown
                }
            }
        } else if class == 0 {
            generic_attr_text(e)
        } else if let Some(c) = self.classes.iter().find(|c| c.id as u16 == class) {
            out.push_str(c.name);
            out.push('.');
            c.rte.attr_text.map_or(AttrText::Unknown, |f| f(self, e))
        } else {
            let _ = write!(out, "{class:02x}.");
            AttrText::Unknown
        };
        match text {
            AttrText::Hidden => return false,
            AttrText::Full(t) => {
                out.push_str(&t);
                return true;
            }
            AttrText::Name(n) => out.push_str(&n),
            AttrText::Unknown => {
                let _ = write!(out, "{:02x}", ea_id(e.id));
            }
        }
        out.push_str(": ");
        let room = CLI_MSG_SIZE.saturating_sub(out.len() - start);
        push_value(e, out, room, newline);
        true
    }
    /// Lines describing an attribute, nothing for a hidden one. Continuation lines begin
    /// with a tabulator.
    pub fn ea_format(&self, e: &Eattr) -> Vec<String> {
        let mut out = String::new();
        let shown = self.ea_show(e, &mut out, "\n\t");
        out.split('\n').filter(|_| shown).map(str::to_owned).collect()
    }

    /// Whole attribute cache for debugging (`rta_dump_all`).
    pub fn rta_dump_all(&self, out: &mut Dump<'_>) {
        let cache = &self.rtas;
        let _ =
            writeln!(out, "Route attribute cache ({} entries, cleanup at {}):", cache.len(), cache.sweep_at);
        for a in cache.table.iter().filter_map(|e| e.upgrade()) {
            rta_dump(&a, out);
            out.push('\n');
        }
        out.push('\n');
    }
}

/// Attributes for debugging (`rta_dump`).
pub fn rta_dump(a: &Rta, out: &mut Dump<'_>) {
    let _ = write!(out, "pref={} {} {} {}", a.pref, a.source.name(), a.scope.text(), a.dest.name());
    let _ = write!(out, " <-{}", a.from);
    for nh in &a.nh {
        if !nh.gw.is_zero() {
            let _ = write!(out, " ->{}", nh.gw);
        }
        if !nh.labels.is_empty() {
            let _ = write!(out, " L {}", format_labels(&nh.labels));
        }
        let _ = write!(out, " [{}]", nh.iface.as_ref().map_or("???", |i| &i.name));
    }
    if !a.eattrs.is_empty() {
        out.push_str(" EA:");
    }
    for e in a.eattrs.iter() {
        let _ = write!(out, " {:02x}:{:02x}.{:02x}={:?}", e.id >> 8, ea_id(e.id), e.flags, e.ty);
        if e.originated {
            out.push('o');
        }
        let _ = match e.val.get() {
            Number(v) => write!(out, ":{v:08x}"),
            Bytes(d) => write!(out, "[{}]:{}", d.len(), Hex(d)),
        };
    }
}

/// Label stack such as `100/200`.
pub fn format_labels(labels: &[u32]) -> String {
    labels.iter().map(u32::to_string).collect::<Vec<_>>().join("/")
}

/// Names of set bits, each with a leading space, followed by the hexadecimal
/// value of bits without a name (`ea_format_bitfield`). `names` are indexed by
/// bit numbers, unnamed bits are empty; only bits from `min` to `max` are named.
pub fn ea_format_bitfield(data: u32, names: &[&str], min: usize, max: usize) -> String {
    let (mut out, mut rest) = (String::new(), data);
    for (i, name) in names.iter().enumerate().take(max.min(32)).skip(min) {
        if data & 1 << i != 0 && !name.is_empty() {
            out.push(' ');
            out.push_str(name);
            rest &= !(1 << i);
        }
    }
    if rest != 0 {
        let _ = write!(out, " {rest:08x}");
    }
    out
}

/// Attributes for `show route all` in the order of BIRD 2.20, where the label stack
/// follows attributes of BGP.
pub(crate) fn shown_attrs(list: &EaList) -> impl Iterator<Item = &Eattr> {
    let labels = list.find(EA_BGP_LABEL_STACK);
    let split = ea_code(ProtoClassId::Bgp, u8::MAX);
    let others = |e: &&Eattr| {
        !matches!(
            e.id,
            EA_BGP_LABEL_STACK
                | EA_FLOW_FIRST_AS
                | EA_FLOW_LOCAL
                | EA_FLOW_ORIGINATOR
                | EA_PROPAGATION
                | EA_RECEIVED_OTC
                | EA_OTC_CONFED
                | EA_OTC_MEMBERS
                | EA_BGP_SENT_NEXT_HOP
                | EA_RECEIVED_MED
                | EA_BGP_INPUT
                | EA_AGG_INPUTS
                | EA_AGG_REFLECTION
        )
    };
    let first = list.iter().filter(others).filter(move |e| e.id <= split);
    let last = list.iter().filter(move |e| e.id > split);
    first.chain(labels).chain(last).filter(|e| !e.undef)
}

/// Text of attributes of the core (`get_generic_attr`).
fn generic_attr_text(e: &Eattr) -> AttrText {
    let name = |s: &'static str| AttrText::Name(s.into());
    match e.id {
        EA_GEN_IGP_METRIC => name("igp_metric"),
        EA_MPLS_LABEL => name("mpls_label"),
        EA_MPLS_POLICY => name("mpls_policy"),
        EA_MPLS_CLASS => name("mpls_class"),
        EA_ASPA_PROVIDERS => name("aspa_providers"),
        EA_EVPN_ESI if e.val.data().len() == 10 => AttrText::Full(format!("evpn_esi: {}", Hex(e.val.data()))),
        EA_EVPN_ESI => AttrText::Full("evpn_esi: <invalid>".into()),
        EA_EVPN_GATEWAY => name("evpn_gateway"),
        EA_BGP_LABEL_STACK => {
            let labels = e.val.data().as_chunks::<4>().0.iter().map(|b| u32::from_be_bytes(*b));
            AttrText::Full(format!("BGP.mpls_label_stack: {}", format_labels(&labels.collect::<Vec<_>>())))
        }
        EA_DAMPING => AttrText::Full(format!("damping: {}", if e.val.int() & 1 != 0 { "on" } else { "off" })),
        _ => AttrText::Unknown,
    }
}

/// Longest text of one line of output.
const CLI_MSG_SIZE: usize = 500;

/// Append the text of a value, split to more lines when it does not fit in one. The first
/// line may have `room` octets.
fn push_value(e: &Eattr, out: &mut String, room: usize, newline: &'static str) {
    if e.undef {
        return out.push_str("undefined");
    }
    let d = e.val.data();
    let start = out.len();
    let lines = |reserve, extra| Lines { start, limit: room.saturating_sub(reserve), reserve, extra, newline };
    let _ = match e.ty {
        EaType::Int => {
            push_num(out, e.val.int());
            Ok(())
        }
        EaType::RouterId => write!(out, "{}", RouterId(e.val.int())),
        EaType::Bitfield => write!(out, "{:08x}", e.val.int()),
        EaType::IpAddress => write!(out, "{}", e.val.ip()),
        EaType::MacAddress => write!(out, "{}", Hex(d)),
        EaType::Opaque => lines(10, 0).push_all(out, d.iter(), |out, b| {
            let _ = write!(out, "{b:02x}");
        }),
        EaType::AsPath => {
            aspath::push(out, d);
            if out.len() - start < room {
                return;
            }
            let path = out.split_off(start);
            lines(24, 0).push_all(out, path.split(' '), String::push_str)
        }
        EaType::IntSet if e.id == EA_ASPA_PROVIDERS => lines(24, 0).push_all(out, sets::iter(d), push_num),
        EaType::IntSet => lines(24, 0).push_all(out, sets::iter(d), sets::push_community),
        EaType::EcSet => lines(64, 0).push_all(out, sets::iter(d), sets::push_ec),
        EaType::LcSet => lines(64, 1).push_all(out, sets::iter(d), sets::push_lc),
        // Attributes of routes do not contain interfaces.
        EaType::Iface => write!(out, "<type {:02x}>", e.ty as u8),
        EaType::String => {
            // The text may be terminated by zero when it comes from outside.
            let text = d.split(|b| *b == 0).next().unwrap_or_default();
            let mut text = bird_lib::text::decode(text).into_owned();
            if text.len() >= room {
                let end = (0..room.saturating_sub(4)).rev().find(|i| text.is_char_boundary(*i));
                text.truncate(end.unwrap_or(0));
                text.push_str("...");
            }
            write!(out, "{text}")
        }
    };
}

/// Items joined by spaces. A new line begins when less than `reserve` octets remain, which
/// gives the same lines as `int_set_format` and others. `extra` are octets counted by some
/// of them for a space after the last item.
struct Lines {
    /// Beginning of the current line.
    start: usize,
    /// Length of the line up to which another item is appended.
    limit: usize,
    reserve: usize,
    extra: usize,
    newline: &'static str,
}
impl Lines {
    fn push_all<T>(
        &mut self,
        out: &mut String,
        items: impl Iterator<Item = T>,
        mut push: impl FnMut(&mut String, T),
    ) -> std::fmt::Result {
        for item in items {
            let len = out.len() - self.start;
            if len > 0 && len + self.extra <= self.limit {
                out.push(' ');
            } else if len > 0 {
                out.push_str(self.newline);
                self.start = out.len();
                self.limit = CLI_MSG_SIZE - 1 - self.reserve;
            }
            push(out, item);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conf::{CommitResult, Config, Reconfig, SymClass};
    use crate::filter::{copy_common, route_key, FilterRef, FilterResult, RouteKey};
    use crate::proto::ProtoClass;

    fn nh(gw: &str, weight: u8, labels: &[u32]) -> Nexthop {
        Nexthop { gw: IpAddr::parse(gw).unwrap(), weight, labels: labels.into(), ..Nexthop::default() }
    }
    fn gws(l: &[Nexthop]) -> Vec<String> {
        l.iter().map(|n| n.gw.to_string()).collect()
    }
    fn rta(med: u32) -> Rta {
        let mut a = Rta::new(Rts::Bgp, Scope::Universe, Rtd::Unicast);
        a.nh.push(nh("10.0.0.1", 0, &[]));
        a.eattrs.set_int(0x0404, 0x80, EaType::Int, med);
        a
    }

    #[test]
    fn hashes_of_different_attributes_differ() {
        let hash = |a: &Eattr| {
            let mut h = std::hash::DefaultHasher::new();
            a.hash(&mut h);
            h.finish()
        };
        let base = Eattr::data(0x0402, 0x40, EaType::AsPath, &[1, 2, 3, 4]);
        let mut list = vec![base.clone(), Eattr::int(0x0402, 0x40, EaType::Int, 4)];
        list.push(Eattr { id: 0x0403, ..base.clone() });
        list.push(Eattr { flags: 0xc0, ..base.clone() });
        list.push(Eattr { ty: EaType::Opaque, ..base.clone() });
        list.push(Eattr { originated: true, ..base.clone() });
        list.push(Eattr { fresh: true, ..base.clone() });
        list.push(Eattr { undef: true, ..base.clone() });
        list.push(Eattr { val: Adata::from([1, 2, 3, 5]).into(), ..base.clone() });
        list.push(Eattr { val: Adata::from([1, 2, 3]).into(), ..base.clone() });
        list.push(Eattr::int(0x0402, 0x40, EaType::Int, 1 << 24));
        list.push(Eattr { originated: true, ..list[1].clone() });
        let hashes: std::collections::HashSet<u64> = list.iter().map(hash).collect();
        assert_eq!(hashes.len(), list.len());
        assert_eq!(hash(&base), hash(&Eattr::data(0x0402, 0x40, EaType::AsPath, &[1, 2, 3, 4])));
    }

    #[test]
    fn nexthops_are_sorted_by_weight_gateway_and_labels() {
        let mut l: Nexthops = [
            nh("10.0.0.2", 0, &[]),
            nh("10.0.0.1", 0, &[]),
            nh("10.0.0.1", 0, &[5]),
            nh("10.0.0.1", 0, &[7]),
            nh("10.0.0.9", 3, &[]),
            nh("10.0.0.1", 0, &[]),
        ]
        .into_iter()
        .collect();
        assert!(!nexthop_is_sorted(&l));
        nexthop_sort(&mut l);
        assert!(nexthop_is_sorted(&l));
        assert_eq!(gws(&l), ["10.0.0.9", "10.0.0.1", "10.0.0.1", "10.0.0.1", "10.0.0.2"]);
        assert_eq!(l[1].labels[..], [7]);
        assert_eq!(l[2].labels[..], [5]);

        let n = l.len();
        nexthop_insert(&mut l, nh("10.0.0.2", 0, &[]));
        assert_eq!(l.len(), n, "a duplicate must not be inserted");
        nexthop_insert(&mut l, nh("10.0.0.1", 1, &[]));
        assert_eq!(l[1].weight, 1);
        assert!(nexthop_is_sorted(&l));
    }

    #[test]
    fn merge_drops_duplicates_and_respects_the_limit() {
        let x = [nh("10.0.0.1", 0, &[]), nh("10.0.0.3", 0, &[])];
        let y = [nh("10.0.0.2", 0, &[]), nh("10.0.0.3", 0, &[]), nh("10.0.0.4", 0, &[])];
        let m = nexthop_merge(&x, &y, 16);
        assert_eq!(gws(&m), ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"]);
        assert_eq!(gws(&nexthop_merge(&x, &y, 2)), ["10.0.0.1", "10.0.0.2"]);
        assert_eq!(gws(&nexthop_merge(&y, &[], 16)), gws(&y));
        assert!(nexthop_merge(&x, &y, 0).is_empty());
    }

    #[test]
    fn onlink_nexthops_are_distinct() {
        let a = nh("10.0.0.1", 0, &[]);
        let b = Nexthop { onlink: true, ..a.clone() };
        assert_eq!(nexthop_merge(std::slice::from_ref(&a), std::slice::from_ref(&b), 8).len(), 2);
        assert!(!nexthops_equal(&[a], &[b]));
    }

    #[test]
    fn equal_blocks_are_interned_once() {
        let mut core = Core::default();
        let a = core.rta_lookup(Rc::new(rta(10)));
        let b = core.rta_lookup(Rc::new(rta(10)));
        let c = core.rta_lookup(Rc::new(rta(20)));
        assert!(Rc::ptr_eq(&a, &b));
        assert!(!Rc::ptr_eq(&a, &c));
        assert!(Rc::ptr_eq(&a, &core.rta_lookup(a.clone())));

        // Every field is significant, for the hash and for the comparison.
        let changes: &[fn(&mut Rta)] = &[
            |a| a.pref = 7,
            |a| a.igp_metric = 7,
            |a| a.from = IpAddr::parse("1.2.3.4").unwrap(),
            |a| a.source = Rts::Static,
            |a| a.dest = Rtd::Blackhole,
            |a| a.resolution_failed = true,
            |a| a.requires_transport = true,
            |a| a.nh[0].labels.push(16),
            |a| a.nh[0].labels_orig = 1,
            |a| a.nh[0].implicit_null = true,
            |a| a.eattrs.set_data(0x0408, 0xc0, EaType::IntSet, &[0, 1, 0, 2]),
            |a| a.eattrs.iter_mut().for_each(|e| e.originated = true),
        ];
        for f in changes {
            let mut x = rta(10);
            f(&mut x);
            let x = core.rta_lookup(Rc::new(x));
            assert!(!Rc::ptr_eq(&a, &x));
        }
    }

    #[test]
    fn private_copy_does_not_change_the_cache() {
        let mut core = Core::default();
        let mut a = core.rta_lookup(Rc::new(rta(10)));
        // The only reference: the block itself is taken out of the cache.
        Rta::make_mut(&mut a).pref = 5;
        let b = core.rta_lookup(Rc::new(rta(10)));
        assert_eq!((a.pref, b.pref), (5, 0));
        assert!(!Rc::ptr_eq(&core.rta_lookup(a.clone()), &b));
    }

    #[test]
    fn unused_sources_do_not_accumulate() {
        let mut core = Core::new(vec![]);
        let dummy = &crate::testutil::DUMMY;
        let p = crate::testutil::add_proto(&mut core, dummy, "p", |id| Box::new(Idle { id }));
        let held: Vec<_> = (0..3000).map(|i| core.rt_get_source(p, i)).collect();
        for i in 0..100_000 {
            core.rt_get_source(p, 1 << 32 | i);
            assert!(core.srcs.by_key.len() <= 2 * held.len());
        }
        assert!(core.srcs.by_proto[&p].len() <= 2 * held.len());
        assert!(held.iter().all(|s| Rc::ptr_eq(s, &core.rt_get_source(p, s.private_id))));
    }

    #[test]
    fn dead_blocks_do_not_accumulate() {
        let mut core = Core::default();
        let kept = core.rta_lookup(Rc::new(rta(0)));
        for i in 1..20_000 {
            core.rta_lookup(Rc::new(rta(i)));
            assert!(core.rtas.len() <= RTA_CACHE_MIN);
        }
        assert!(Rc::ptr_eq(&kept, &core.rta_lookup(Rc::new(rta(0)))));

        let many: Vec<_> = (0..5000).map(|i| core.rta_lookup(Rc::new(rta(i)))).collect();
        assert!(core.rtas.len() >= 5000);
        drop(many);
        core.evloop.now = RTA_SWEEP_PERIOD;
        core.rt_prune_sources();
        assert_eq!(core.rtas.len(), 1);

        // The same soon after another cleanup
        let many: Vec<_> = (0..5000).map(|i| core.rta_lookup(Rc::new(rta(i)))).collect();
        core.rt_prune_sources();
        let size = core.rtas.table.mem_size();
        drop(many);
        core.rt_prune_sources();
        assert!(core.rtas.table.mem_size() < size / 8, "{} of {size}", core.rtas.table.mem_size());
    }

    #[test]
    fn normalization() {
        let mut core = Core::default();
        let mut a = rta(10);
        a.eattrs.iter_mut().for_each(|e| e.fresh = true);
        a.eattrs.unset(0x0499, true);
        let a = core.rta_lookup(Rc::new(a));
        assert_eq!(*a, rta(10));

        let mut l = rta(10).eattrs;
        l.set(Eattr { originated: true, fresh: true, ..Eattr::int(0x0404, 0, EaType::Int, 5) });
        let e = l.find(0x0404).unwrap();
        assert_eq!((e.val.int(), e.originated, e.fresh), (5, false, true));
        l.unset(0x0404, true);
        assert!(l.find(0x0404).is_none() && l.find_any(0x0404).is_some());
        l.normalize();
        assert!(l.is_empty());
    }

    #[test]
    fn range_of_attributes() {
        let mut l = EaList::new();
        for id in [5, 0x0a01, 0x0a05, 0x0a10, 0x0b00] {
            l.set_int(id, 0, EaType::Int, 0);
        }
        l.unset(0x0a05, false);
        let ids: Vec<_> = l.range(0x0a00, 0x20).map(|e| e.id).collect();
        assert_eq!(ids, [0x0a01, 0x0a10]);
        assert_eq!(l.range(0xfff0, 0x20).count(), 0);
    }

    struct Idle {
        id: ProtoId,
    }
    impl crate::proto::Proto for Idle {
        crate::proto_common!();
    }

    fn attr_core() -> Core {
        static IDLE: ProtoClass = ProtoClass {
            id: ProtoClassId::Bgp,
            init: |_, id, _| Box::new(Idle { id }),
            parse_item: |p, cf| {
                if !p.eat_kw("key")? {
                    return Ok(false);
                }
                cf.spec = Box::new(route_key(p)?.unwrap());
                Ok(true)
            },
            ..crate::testutil::DUMMY_CLASS
        };
        Core::new(vec![&IDLE])
    }

    fn candidate(core: &Core, text: &str) -> Config {
        let text = format!("router id 1; {text} protocol dummy {{ disabled; }}");
        core.config_parse_str("test", &text).unwrap()
    }

    fn attr_code(cf: &Config, name: &str) -> EaCode {
        match *cf.root_scope.find(name).unwrap().class.borrow() {
            SymClass::Attribute(a) => a.code,
            _ => panic!("expected attribute {name}"),
        }
    }

    #[test]
    fn custom_attributes_checks() {
        let mut core = attr_core();
        core.params.config_name = crate::testutil::temp_dir("attrs").join("check.conf");
        let input = "attribute int tone; protocol dummy {}";
        for (tail, expected) in [
            ("", "0020 "),
            ("wrong;", "8002 "),
            ("attribute int tone;", "Symbol 'tone' already defined"),
            ("attribute string tone;", "Symbol 'tone' already defined"),
        ] {
            std::fs::write(&core.params.config_name, format!("{input} {tail}")).unwrap();
            for _ in 0..2 {
                let output = core.cli_run("configure check");
                assert!(output.contains(expected), "{output}");
                assert!(core.custom_attrs().is_empty());
            }
        }
    }

    #[test]
    fn custom_attributes_overlapping_candidates() {
        let mut core = attr_core();
        let prefix = candidate(&core, "attribute int shade;");
        let full = candidate(&core, "attribute int shade; attribute int color;");
        let stale = [
            candidate(&core, "attribute int shade; attribute string color;"),
            candidate(&core, "attribute int shade; attribute int other;"),
        ];
        // The first entry already belongs to the receiver when the prefix
        // is published. Undo must accept that same registry.
        let shade = core.custom_attr("shade", EaType::Int).unwrap();
        assert_eq!(core.config_commit(prefix, Reconfig::Hard, Btime::ZERO), CommitResult::Done);
        let previous = core.config.clone().unwrap();
        assert_eq!(core.config_commit(full, Reconfig::Hard, Btime::ZERO), CommitResult::Done);
        for cf in stale {
            assert_eq!(core.config_commit(cf, Reconfig::Soft, Btime::secs(60)), CommitResult::Rejected);
        }
        let names: Vec<_> = core.custom_attrs().iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names, ["shade", "color"]);
        assert_eq!(core.config_status(), (CommitResult::Done, None));
        assert_eq!(core.config_undo(), CommitResult::Done);
        assert!(Rc::ptr_eq(&core.custom_attrs()[0], &shade));
        assert!(Rc::ptr_eq(core.config.as_ref().unwrap(), &previous));
        assert!(previous.root_scope.find("color").is_none());
    }

    #[test]
    fn custom_attributes_from_another_core() {
        let shade = "attribute int shade;";
        let color = "attribute int color;";
        let (portable, plain, reused, appended) = {
            let mut core = attr_core();
            let portable = candidate(&core, color);
            let first = candidate(&core, shade);
            assert_eq!(core.config_commit(first, Reconfig::Hard, Btime::ZERO), CommitResult::Done);
            (portable, candidate(&core, ""), candidate(&core, shade), candidate(&core, color))
        };

        let mut core = attr_core();
        assert_eq!(core.config_commit(plain, Reconfig::Hard, Btime::ZERO), CommitResult::Done);
        assert_eq!(core.config_commit(portable, Reconfig::Hard, Btime::ZERO), CommitResult::Done);
        let active = core.config.as_ref().unwrap().clone();
        assert_eq!(attr_code(&active, "color"), attr_code(&reused, "shade"));
        assert_ne!(attr_code(&active, "color"), attr_code(&appended, "color"));
        let results = [reused, appended].map(|cf| core.config_commit(cf, Reconfig::Hard, Btime::ZERO));
        assert_eq!(results, [CommitResult::Rejected; 2]);
        assert!(Rc::ptr_eq(core.config.as_ref().unwrap(), &active));
        assert_eq!(core.custom_attrs().len(), 1);
        let local = candidate(&core, color);
        assert_eq!(core.config_undo(), CommitResult::Done);
        assert_eq!(core.config_commit(local, Reconfig::Hard, Btime::ZERO), CommitResult::Done);
    }

    #[test]
    fn custom_attributes_recovered_after_publication() {
        let published = {
            let mut core = attr_core();
            let cf = candidate(&core, "attribute int shade;");
            assert_eq!(core.config_commit(cf, Reconfig::Hard, Btime::ZERO), CommitResult::Done);
            core.config.clone().unwrap()
        };
        let cf = Rc::into_inner(published).unwrap();
        let mut core = attr_core();
        let other = core.custom_attr("other", EaType::String).unwrap();
        assert_eq!(attr_code(&cf, "shade"), other.code);
        assert_eq!(core.config_commit(cf, Reconfig::Hard, Btime::ZERO), CommitResult::Rejected);
        assert!(core.config.is_none());
        assert_eq!(core.custom_attrs(), &[other]);
    }

    #[test]
    fn custom_attributes_publish_and_undo() {
        let mut core = attr_core();
        let text = "router id 1; attribute int shade; attribute int color;
            filter paint { color = 7; shade = 9; accept; }
            protocol dummy { disabled; key color; }";
        let cf = core.config_parse_str("test", text).unwrap();
        let color = attr_code(&cf, "color");
        assert_eq!(core.config_commit(cf, Reconfig::Hard, Btime::ZERO), CommitResult::Done);
        let active = core.config.as_ref().unwrap().clone();
        let src = core.rt_get_source(active.protos[0].proto.get(), 0);
        let mut route = Rte::new(Rta::new_discard(Rts::Static), &src);
        let net = bird_lib::NetAddr::ip4(bird_lib::Ip4(0x0a000000), 8);
        let filter = active.root_scope.find("paint").unwrap().filter().unwrap();
        assert_eq!(core.f_run(&FilterRef::Filter(filter), &net, &mut route, false), FilterResult::Accept);
        let keys = std::slice::from_ref(active.protos[0].spec::<RouteKey>());
        let mut merged = Rta::new_discard(Rts::Aggregated);
        copy_common(keys, std::iter::once(&route), &mut merged);
        assert_eq!(merged.eattrs.get_int(color, 0), 7);

        let typed = candidate(&core, "attribute string color;");
        let other = attr_code(&typed, "color");
        assert_ne!(color, other);
        assert_eq!(core.config_commit(typed, Reconfig::Hard, Btime::ZERO), CommitResult::Done);
        let shown: Vec<_> = shown_attrs(&route.attrs.eattrs).flat_map(|e| core.ea_format(e)).collect();
        assert_eq!(shown, ["shade: 9", "color: 7"]);
        assert_eq!(core.config_undo(), CommitResult::Done);
        assert_eq!(attr_code(core.config.as_ref().unwrap(), "color"), color);
        let next = candidate(&core, "attribute int fresh; attribute string color;");
        assert_eq!(attr_code(&next, "color"), other);
    }

    #[test]
    fn custom_attributes_queue() {
        for immediate in [None, Some("queued"), Some("other")] {
            let mut core = attr_core();
            let change = |core: &mut Core, name: &str| {
                let cf = candidate(core, &format!("attribute int {name};"));
                core.config_commit(cf, Reconfig::Hard, Btime::ZERO)
            };
            assert_eq!(change(&mut core, "original"), CommitResult::Done);
            let old = core.config.as_ref().unwrap().clone();
            core.config_add_obstacle(&old);
            assert_eq!(change(&mut core, "active"), CommitResult::Progress);
            assert_eq!(change(&mut core, "replaced"), CommitResult::Queued);
            assert_eq!(change(&mut core, "cancelled"), CommitResult::Queued);
            assert_eq!(core.config_undo(), CommitResult::Unqueued);
            assert_eq!(change(&mut core, "queued"), CommitResult::Queued);
            assert_eq!(core.custom_attrs().len(), 2);
            let registered = immediate.map(|name| core.custom_attr(name, EaType::Int).unwrap());
            core.config_del_obstacle(&old);
            core.run_events(crate::evloop::Class::Normal, usize::MAX);
            assert_eq!(core.custom_attrs().len(), 3);
            let last = core.custom_attrs().last().unwrap();
            assert_eq!(last.name, immediate.unwrap_or("queued"));
            if let Some(a) = registered {
                assert!(Rc::ptr_eq(last, &a));
            }
            assert_eq!(core.config_generation(), if immediate == Some("other") { 2 } else { 3 });
        }
    }

    #[test]
    fn custom_attributes_limit_and_explicit_bgp() {
        let mut core = attr_core();
        let mut text = String::new();
        for i in 0..EA_CUSTOM_BIT - 1 {
            write!(text, "attribute int field{i};").unwrap();
        }
        let cf = candidate(&core, &text);
        assert_eq!(core.config_commit(cf, Reconfig::Hard, Btime::ZERO), CommitResult::Done);
        let err = core.config_parse_str("test", "attribute int last; attribute int last;").unwrap_err();
        assert_eq!(err.msg, "Symbol 'last' already defined");
        let cf = candidate(&core, "attribute int last;");
        assert_eq!(core.config_commit(cf, Reconfig::Hard, Btime::ZERO), CommitResult::Done);
        let err = core.config_parse_str("test", "attribute string last;").unwrap_err();
        assert_eq!(err.msg, "Too many custom attributes.");
        let cf = candidate(&core, "attribute int last; attribute bgp 99 bytestring extra;");
        assert_eq!(attr_code(&cf, "last"), u16::MAX);
        assert_eq!(attr_code(&cf, "extra"), ea_code(ProtoClassId::Bgp, 99));
        assert_eq!(core.config_commit(cf, Reconfig::Hard, Btime::ZERO), CommitResult::Done);
        assert_eq!(core.custom_attr("last", EaType::Int).unwrap().code, u16::MAX);
        assert!(core.custom_attr("last", EaType::String).is_none());
        assert_eq!(core.custom_attrs().len(), EA_CUSTOM_BIT as usize);
    }

    #[test]
    fn route_sources() {
        let mut core = Core::new(vec![]);
        let mut proto = |name| {
            crate::testutil::add_proto(&mut core, &crate::testutil::DUMMY, name, |id| Box::new(Idle { id }))
        };
        let (p, q) = (proto("p"), proto("q"));
        let main = core.rt_get_source(p, 0);
        assert!(Rc::ptr_eq(&main, &core.rt_get_source(p, 0)));
        let (second, other) = (core.rt_get_source(p, 7), core.rt_get_source(q, 0));
        assert_eq!((second.private_id, other.proto, &**other.proto_name.borrow()), (7, q, "q"));
        let ids = [main.global_id, second.global_id, other.global_id];
        assert_eq!(ids, [1, 2, 3], "zero stands for no source");

        // Unused sources are dropped and their global identifiers used again.
        core.rt_prune_sources();
        assert!(core.rt_find_source(p, 7).is_some());
        drop(second);
        core.rt_prune_sources();
        assert!(core.rt_find_source(p, 7).is_none());
        assert_eq!(core.rt_get_source(q, 9).global_id, 2);

        // An object published by the protocol is in all its sources, new ones too.
        core.rt_publish_info(p, Rc::new(5u32));
        let new = core.rt_get_source(p, 8);
        let info = |s: &RteSrc| s.info.borrow().as_ref().and_then(|i| i.downcast_ref::<u32>().copied());
        assert_eq!([info(&main), info(&new), info(&other)], [Some(5), Some(5), None]);

        // The index of sources of protocols follows them.
        let known = |core: &Core, p| core.srcs.by_proto.get(&p).cloned();
        assert_eq!((known(&core, p), known(&core, q)), (Some(vec![0, 8]), Some(vec![0, 9])));
        drop((new, other));
        core.rt_prune_sources();
        assert_eq!((known(&core, p), known(&core, q)), (Some(vec![0]), None));
        core.rt_publish_info(p, Rc::new(6u32));
        assert_eq!(info(&main), Some(6));

        // Memory for very many of them is returned.
        let many: Vec<_> = (0..30_000).map(|i| core.rt_get_source(p, i)).collect();
        core.rt_prune_sources();
        assert_eq!(core.srcs.by_key.len(), 30_000);
        drop(many);
        core.rt_prune_sources();
        assert_eq!(known(&core, p), Some(vec![0]));
        let room = (core.srcs.by_key.capacity(), core.srcs.by_proto[&p].capacity());
        assert!(room.0 < 1000 && room.1 < 1000, "{room:?}");
    }

    #[test]
    fn attribute_text() {
        let mut core = Core::default();
        let custom = core.custom_attr("my_attr", EaType::Int).unwrap();
        assert!(Rc::ptr_eq(&custom, &core.custom_attr("my_attr", EaType::Int).unwrap()));
        assert_ne!(custom.code, core.custom_attr("my_attr", EaType::String).unwrap().code);
        let text = |e: Eattr| core.ea_format(&e).join("|");
        assert_eq!(text(Eattr::int(custom.code, 0, EaType::Int, 5)), "my_attr: 5");
        assert_eq!(text(Eattr::int(EA_GEN_IGP_METRIC, 0, EaType::Int, 5)), "igp_metric: 5");
        assert_eq!(text(Eattr::int(0x0c07, 0, EaType::RouterId, 0x0a000001)), "0c.07: 10.0.0.1");
        assert_eq!(text(Eattr::int(0x0c07, 0, EaType::Bitfield, 0xff)), "0c.07: 000000ff");
        assert_eq!(text(Eattr::data(0x0c07, 0, EaType::Opaque, &[1, 0xab])), "0c.07: 01 ab");
        assert_eq!(
            text(Eattr::data(0x0c07, 0, EaType::MacAddress, &[1, 2, 3, 4, 5, 6])),
            "0c.07: 01:02:03:04:05:06"
        );
        assert_eq!(text(Eattr::data(0x0c07, 0, EaType::String, b"text\0")), "0c.07: text");
        assert_eq!(text(Eattr::data(EA_EVPN_ESI, 0, EaType::Opaque, &[0; 3])), "evpn_esi: <invalid>");
        assert_eq!(
            text(Eattr::data(EA_EVPN_ESI, 0, EaType::Opaque, &[1; 10])),
            "evpn_esi: 01:01:01:01:01:01:01:01:01:01"
        );
        assert_eq!(
            text(Eattr::data(EA_ASPA_PROVIDERS, 0, EaType::IntSet, &[0, 0, 0, 1, 0, 1, 0, 0])),
            "aspa_providers: 1 65536"
        );
        let ip = IpAddr::parse("10.1.2.3").unwrap().octets();
        assert_eq!(text(Eattr::data(0x0c07, 0, EaType::IpAddress, &ip)), "0c.07: 10.1.2.3");
        assert_eq!(text(Eattr::data(0x0c07, 0, EaType::IpAddress, &[ip, ip].concat())), "0c.07: 10.1.2.3");
    }

    #[test]
    fn long_sets_continue_on_further_lines() {
        // Lines are broken where int_set_format() does it, with a buffer of
        // 500 octets, 7 of them taken by the name, and a reserve of 24.
        let item = "(65535,65535)";
        let wrap = |count| {
            let mut out = "name".to_string();
            let mut lines = Lines { start: 4, limit: 500 - 7 - 24, reserve: 24, extra: 0, newline: "\n" };
            let _ = lines.push_all(&mut out, (0..count).map(|_| item), String::push_str);
            out[4..].split('\n').map(str::to_owned).collect::<Vec<_>>()
        };
        let lines = wrap(80);
        let per_line: Vec<_> = lines.iter().map(|l| l.matches('(').count()).collect();
        // Items take 14 octets with a space; n items are 14 n - 1 octets long.
        // First line: another item is added while 14 n - 1 <= 469, that is n <= 33.
        // Next lines: while 14 n - 1 <= 475, that is n <= 34.
        assert_eq!(per_line, [34, 35, 11]);
        assert!(lines.iter().all(|l| !l.ends_with(' ') && l.len() < CLI_MSG_SIZE));
        assert_eq!(wrap(0), [""]);
    }

    /// The last items of lines printed by BIRD 2.20.1 for the same attributes.
    #[test]
    fn lines_break_as_in_the_original() {
        let mut core = Core::default();
        let mut last = |name: &str, ty: EaType, set: Adata| -> Vec<String> {
            let id = core.custom_attr(name, ty).unwrap().code;
            let lines = core.ea_format(&Eattr::data(id, 0, ty, &set));
            assert!(lines[1..].iter().all(|l| l.starts_with("\t(")));
            lines.iter().map(|l| l[l.rfind('(').unwrap()..].to_string()).collect()
        };
        // Names have the same length as those of attributes of BGP.
        let set = sets::from_iter((0..90).map(|i: u32| (65001 << 16) + i * 37));
        let lines = last("BGP.community", EaType::IntSet, set);
        assert_eq!(lines, ["(65001,1406)", "(65001,2775)", "(65001,3293)"]);

        let set = sets::from_iter((0..90).map(|i: u64| (0x0002 << 48) + (65001 << 32) + i * 1000));
        let lines = last("BGP.ext_community", EaType::EcSet, set);
        assert_eq!(
            lines,
            ["(rt, 65001, 22000)", "(rt, 65001, 45000)", "(rt, 65001, 68000)", "(rt, 65001, 89000)"]
        );

        let set = sets::from_iter((0..90).map(|i: u32| sets::Lc { asn: 65001, ldp1: i, ldp2: i * i }));
        let lines = last("BGP.large_community", EaType::LcSet, set);
        assert_eq!(
            lines,
            ["(65001, 25, 625)", "(65001, 50, 2500)", "(65001, 75, 5625)", "(65001, 89, 7921)"]
        );
    }

    #[test]
    fn bitfields() {
        let names = ["", "lock", "mtu", ""];
        assert_eq!(ea_format_bitfield(0b0110, &names, 1, 4), " lock mtu");
        assert_eq!(ea_format_bitfield(0b0110, &names, 2, 4), " mtu 00000002");
        assert_eq!(ea_format_bitfield(0b1001, &names, 0, 4), " 00000009");
        assert_eq!(ea_format_bitfield(0, &names, 0, 4), "");
    }
}
