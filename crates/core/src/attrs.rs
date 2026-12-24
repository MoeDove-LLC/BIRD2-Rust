//! Route attributes: next hops, extended attributes, attribute blocks and
//! route sources (`nest/rt-attr.c`).

use crate::filter::{AttrDef, Ty};
use crate::hostcache::HostEntry;
use crate::iface::{same_iface, Iface};
use crate::proto::{ProtoClassId, ProtoId};
use crate::Core;
use bird_lib::{IpAddr, Scope};
use smallvec::SmallVec;
use std::any::Any;
use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};

/// Attribute data: byte string, or a sequence of big endian 32-bit words for
/// sets and paths.
pub type Adata = Rc<[u8]>;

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
            labels: SmallVec::new(),
        }
    }
}

impl Nexthop {
    /// Equality ignoring `labels_orig` (`nexthop_equal`).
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
        self.equal(o) && self.labels_orig == o.labels_orig
    }
}
impl Eq for Nexthop {}

/// Next hops of a route; never empty for `Rtd::Unicast`.
pub type Nexthops = SmallVec<[Nexthop; 1]>;

/// Merge two sorted multipath next hops, dropping duplicates, up to `max`
/// entries (`nexthop_merge`).
pub fn nexthop_merge(x: &[Nexthop], y: &[Nexthop], max: usize) -> Nexthops {
    let _ = (x, y, max);
    todo!()
}
/// Sort to the canonical order (`nexthop_sort`).
pub fn nexthop_sort(x: &mut Nexthops) {
    let _ = x;
    todo!()
}
/// Insert to a sorted list (`nexthop_insert`).
pub fn nexthop_insert(x: &mut Nexthops, n: Nexthop) {
    let _ = (x, n);
    todo!()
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
pub const EA_MPLS_CLASS: EaCode = ea_code(ProtoClassId::None, 3);
pub const EA_ASPA_PROVIDERS: EaCode = ea_code(ProtoClassId::None, 4);
pub const EA_EVPN_ESI: EaCode = ea_code(ProtoClassId::None, 5);
/// Not in BIRD 2.20. The filter attribute `damping`; a route with the value
/// `false` is exempt from route damping.
pub const EA_DAMPING: EaCode = ea_code(ProtoClassId::None, 6);

/// Attributes of the core available in filters.
pub const CORE_ATTRS: &[AttrDef] = &[
    AttrDef::new("igp_metric", EaType::Int, Ty::Int, EA_GEN_IGP_METRIC),
    AttrDef::new("mpls_label", EaType::Int, Ty::Int, EA_MPLS_LABEL),
    AttrDef::new("mpls_policy", EaType::Int, Ty::EnumMplsPolicy, EA_MPLS_POLICY),
    AttrDef::new("mpls_class", EaType::Int, Ty::Int, EA_MPLS_CLASS),
    AttrDef::new("aspa_providers", EaType::IntSet, Ty::Clist, EA_ASPA_PROVIDERS),
    AttrDef::new("evpn_esi", EaType::Opaque, Ty::Bytestring, EA_EVPN_ESI),
    AttrDef::new("damping", EaType::Bitfield, Ty::Bool, EA_DAMPING).bit(0),
];

/// Attributes of interfaces (`EA_IFACE_*`), stored in [`Iface::attrs`].
pub const EA_IFACE_TYPE: EaCode = ea_code(ProtoClassId::Device, 0);
pub const EA_IFACE_BRIDGE_VLAN_FILTERING: EaCode = ea_code(ProtoClassId::Device, 1);
pub const EA_IFACE_VXLAN_ID: EaCode = ea_code(ProtoClassId::Device, 2);
pub const EA_IFACE_VXLAN_LEARNING: EaCode = ea_code(ProtoClassId::Device, 3);
pub const EA_IFACE_VXLAN_IP_ADDR: EaCode = ea_code(ProtoClassId::Device, 4);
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

#[derive(Clone, Debug)]
pub enum EaVal {
    Int(u32),
    Ptr(Adata),
    Iface(Rc<Iface>),
}

impl PartialEq for EaVal {
    fn eq(&self, o: &EaVal) -> bool {
        match (self, o) {
            (EaVal::Int(a), EaVal::Int(b)) => a == b,
            (EaVal::Ptr(a), EaVal::Ptr(b)) => a == b,
            (EaVal::Iface(a), EaVal::Iface(b)) => Rc::ptr_eq(a, b),
            _ => false,
        }
    }
}
impl Eq for EaVal {}

impl EaVal {
    pub fn int(&self) -> u32 {
        match self {
            EaVal::Int(v) => *v,
            _ => 0,
        }
    }
    /// Data, empty for other kinds.
    pub fn data(&self) -> &[u8] {
        match self {
            EaVal::Ptr(d) => d,
            _ => &[],
        }
    }
    pub fn adata(&self) -> Option<&Adata> {
        match self {
            EaVal::Ptr(d) => Some(d),
            _ => None,
        }
    }
    /// Address stored in an `IpAddress` attribute.
    pub fn ip(&self) -> IpAddr {
        self.data().try_into().map_or(IpAddr::NONE, IpAddr::from_octets)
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

impl Eattr {
    pub fn new(id: EaCode, flags: u8, ty: EaType, val: EaVal) -> Eattr {
        Eattr { id, flags, ty, originated: false, fresh: false, undef: false, val }
    }
    pub fn int(id: EaCode, flags: u8, ty: EaType, val: u32) -> Eattr {
        Eattr::new(id, flags, ty, EaVal::Int(val))
    }
    pub fn data(id: EaCode, flags: u8, ty: EaType, val: &[u8]) -> Eattr {
        Eattr::new(id, flags, ty, EaVal::Ptr(val.into()))
    }
}

/// Extended attributes sorted by code, at most one of each code.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct EaList(Vec<Eattr>);

impl EaList {
    pub const fn new() -> EaList {
        EaList(Vec::new())
    }
    /// Defined attribute (`ea_find`).
    pub fn find(&self, id: EaCode) -> Option<&Eattr> {
        self.find_any(id).filter(|a| !a.undef)
    }
    /// Attribute including explicitly undefined ones (`EA_ALLOW_UNDEF`).
    pub fn find_any(&self, id: EaCode) -> Option<&Eattr> {
        self.0.binary_search_by_key(&id, |a| a.id).ok().map(|i| &self.0[i])
    }
    pub fn get_int(&self, id: EaCode, def: u32) -> u32 {
        self.find(id).map_or(def, |a| a.val.int())
    }
    pub fn get_data(&self, id: EaCode) -> Option<&Adata> {
        self.find(id).and_then(|a| a.val.adata())
    }
    /// Add or replace.
    pub fn set(&mut self, a: Eattr) {
        match self.0.binary_search_by_key(&a.id, |a| a.id) {
            Ok(i) => self.0[i] = a,
            Err(i) => self.0.insert(i, a),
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
/// copy by [`Rc::make_mut`].
#[derive(Clone, Debug)]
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
    pub pref: u16,
    pub nh: Nexthops,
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
            pref: 0,
            nh: Nexthops::new(),
        }
    }
    pub fn is_reachable(&self) -> bool {
        self.dest == Rtd::Unicast
    }
    /// First next hop.
    pub fn nexthop(&self) -> Option<&Nexthop> {
        self.nh.first()
    }
}

impl PartialEq for Rta {
    fn eq(&self, o: &Rta) -> bool {
        self.source == o.source
            && self.scope == o.scope
            && self.dest == o.dest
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

/// Interned attribute blocks.
#[derive(Default)]
pub struct RtaCache {
    pub(crate) table: hashbrown::HashTable<(u64, Weak<Rta>)>,
    /// Number of entries which triggers the next removal of dead ones.
    pub(crate) sweep_at: usize,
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
    /// `rte_better`, which have no access to the instance.
    pub info: RefCell<Option<Rc<dyn Any>>>,
    /// Name of the protocol, kept for messages about routes outliving it.
    pub proto_name: RefCell<Rc<str>>,
    pub(crate) dead: Cell<bool>,
}

impl RteSrc {
    /// Published object of a known type.
    pub fn info<T: 'static>(&self) -> Option<Rc<T>> {
        self.info.borrow().clone()?.downcast().ok()
    }
}
impl std::fmt::Debug for RteSrc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.proto_name.borrow(), self.private_id)
    }
}

#[derive(Default)]
pub struct SrcTable {
    pub(crate) by_key: std::collections::HashMap<(ProtoId, u64), Rc<RteSrc>>,
    pub(crate) ids: bird_lib::bits::Hmap,
}

/// Custom attributes defined by `attribute`, by index in their code.
#[derive(Default)]
pub struct CustomAttrs {
    pub list: Vec<Rc<CustomAttr>>,
}
#[derive(Debug)]
pub struct CustomAttr {
    pub name: String,
    pub ty: EaType,
    pub code: EaCode,
}

#[allow(unused_variables)]
impl Core {
    /// Interned block equal to `a` (`rta_lookup`).
    pub fn rta_lookup(&mut self, a: Rc<Rta>) -> Rc<Rta> {
        todo!()
    }
    /// Find or create a route source (`rt_get_source`). Sources live as long as
    /// somebody holds them and are dropped by [`Core::rt_prune_sources`].
    pub fn rt_get_source(&mut self, pid: ProtoId, private_id: u64) -> Rc<RteSrc> {
        todo!()
    }
    pub fn rt_find_source(&self, pid: ProtoId, private_id: u64) -> Option<Rc<RteSrc>> {
        self.srcs.by_key.get(&(pid, private_id)).cloned()
    }
    pub fn rt_prune_sources(&mut self) {
        todo!()
    }
    /// Find or register a custom attribute (`ca_lookup`). `None` means `Too many
    /// custom attributes.`
    pub fn custom_attr(&mut self, name: &str, ty: EaType) -> Option<Rc<CustomAttr>> {
        todo!()
    }
    /// Lines describing a route for `show route all` (`rta_show`).
    pub fn rta_show(&self, cli: &crate::cli::CliRef, a: &Rta) {
        todo!()
    }
}
