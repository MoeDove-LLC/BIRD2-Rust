//! Filters: values, attributes and entry points (`filter/filter.c`,
//! `filter/data.c`).

pub(crate) mod block;
mod code;
mod group;
pub mod interp;
pub(crate) mod methods;
pub(crate) mod names;
pub mod parse;
mod route;
mod set;
#[cfg(test)]
mod tests;
pub mod tree;
mod value;

pub use code::{Expr, Function, Line};
pub use group::{copy_common, route_key, KeyBytes, KeyError, RouteKey};
pub use interp::set_assert_hook;
pub use tree::{Interval, Intervals};
pub use value::null_adata;

use crate::dump::Dump;
use crate::attrs::{Adata, EaCode, EaType, Rtd, Rts};
use crate::channel::ChannelId;
use crate::conf::{Config, SymClass, SymRef};
use crate::sets::Lc;
use crate::table::{Rte, TableConfig};
use crate::trie::Trie;
use crate::Core;
use bird_lib::{IpAddr, MacAddr, NetAddr, NetType, Rd, Scope};
use interp::{EvalMode, RouteArg};
use std::borrow::Cow;
use std::cell::Cell;
use std::rc::Rc;

/// Type of a value, numerically equal to `T_*`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
#[repr(u8)]
pub enum Ty {
    #[default]
    Void = 0x00,
    None = 0x01,
    Int = 0x10,
    Bool = 0x11,
    Pair = 0x12,
    Quad = 0x13,
    Ip = 0x20,
    Net = 0x21,
    String = 0x22,
    PathMask = 0x23,
    Path = 0x24,
    Clist = 0x25,
    Ec = 0x26,
    Eclist = 0x27,
    Lc = 0x28,
    Lclist = 0x29,
    Rd = 0x2a,
    PathMaskItem = 0x2b,
    Bytestring = 0x2c,
    Mac = 0x2d,
    EnumRts = 0x30,
    EnumBgpOrigin = 0x31,
    EnumScope = 0x32,
    EnumRtd = 0x33,
    EnumRoa = 0x34,
    EnumAspa = 0x35,
    EnumNetType = 0x36,
    EnumRaPreference = 0x37,
    EnumAf = 0x38,
    EnumMplsPolicy = 0x39,
    EnumNetEvpnType = 0x3a,
    EnumKbrSource = 0x3b,
    EnumEmpty = 0x3f,
    Route = 0x78,
    RoutesBlock = 0x79,
    Set = 0x80,
    PrefixSet = 0x81,
}

/// Value of the filter language (`struct f_val`).
///
/// The representation is given because the compiler would hide the kind of the value in
/// that of the network, and it takes more time to get it from there.
#[derive(Clone, Debug, Default)]
#[repr(u8)]
pub enum Val {
    #[default]
    Void,
    Int(u32),
    Bool(bool),
    Pair(u32),
    Quad(u32),
    Enum(Ty, u32),
    Ip(IpAddr),
    Rd(Rd),
    Mac(MacAddr),
    Ec(u64),
    Lc(Lc),
    Net(NetAddr),
    String(Rc<str>),
    Bytestring(Adata),
    Path(Adata),
    PathMask(Rc<PathMask>),
    PathMaskItem(Box<PathMaskItem>),
    Clist(Adata),
    Eclist(Adata),
    Lclist(Adata),
    /// `None` is the empty set.
    Set(Option<Rc<Intervals>>),
    PrefixSet(Rc<Trie>),
    /// Route with its network.
    Route(Option<Rc<(NetAddr, Rte)>>),
    RoutesBlock(Rc<[(NetAddr, Rte)]>),
}

/// Item of a path mask `[= 1 * 2..3 [4, 5] ? =]`.
#[derive(Clone, Debug)]
pub enum PathMaskItem {
    Asn(u32),
    Question,
    Asterisk,
    Range(u32, u32),
    Set(Option<Rc<Intervals>>),
    Loop,
}
pub type PathMask = Vec<PathMaskItem>;

/// Dynamic attribute as seen by filters (`struct f_dynamic_attr`).
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct DynAttr {
    pub ty: EaType,
    pub f_type: Ty,
    pub code: EaCode,
    /// Bit number for parts of a bitfield.
    pub bit: Option<u8>,
    pub flags: u8,
    pub readonly: bool,
    /// The value is just a part of the attribute.
    pub part: Option<&'static AttrPart>,
}

/// A value inside of an opaque attribute, for filters an attribute of its own. Not
/// in BIRD 2.20.
#[derive(Debug)]
pub struct AttrPart {
    /// `None` when the attribute does not contain it.
    pub get: fn(&[u8]) -> Option<Val>,
    /// New value of the attribute, given the present one (empty if there is none)
    /// and that of the part. Not used for read-only parts.
    pub set: fn(&[u8], Val) -> Vec<u8>,
}
impl PartialEq for AttrPart {
    fn eq(&self, o: &Self) -> bool {
        std::ptr::eq(self, o)
    }
}

/// Attribute registered by a protocol class or by the core.
#[derive(Clone, Copy, Debug)]
pub struct AttrDef {
    /// Name in filters, e.g. `bgp_path`.
    pub name: &'static str,
    pub attr: DynAttr,
    /// The name is a misspelling kept for compatibility. The parser warns
    /// `Attribute NAME is deprecated (typo), use X` with the given name X.
    pub use_instead: Option<&'static str>,
}
impl DynAttr {
    pub const fn new(ty: EaType, f_type: Ty, code: EaCode) -> DynAttr {
        DynAttr { ty, f_type, code, bit: None, flags: 0, readonly: false, part: None }
    }
}
impl AttrDef {
    pub const fn new(name: &'static str, ty: EaType, f_type: Ty, code: EaCode) -> AttrDef {
        AttrDef { name, attr: DynAttr::new(ty, f_type, code), use_instead: None }
    }
    pub const fn flags(mut self, flags: u8) -> AttrDef {
        self.attr.flags = flags;
        self
    }
    pub const fn bit(mut self, bit: u8) -> AttrDef {
        self.attr.bit = Some(bit);
        self
    }
    pub const fn part(mut self, part: &'static AttrPart) -> AttrDef {
        self.attr.part = Some(part);
        self
    }
    pub const fn readonly(mut self) -> AttrDef {
        self.attr.readonly = true;
        self
    }
    /// Mark a deprecated misspelling of another name.
    pub const fn typo_of(mut self, name: &'static str) -> AttrDef {
        self.use_instead = Some(name);
        self
    }
}

/// Named or anonymous filter.
#[derive(Debug)]
pub struct Filter {
    /// `None` for an anonymous one.
    pub id: Option<FilterId>,
    pub root: Line,
}
/// Part of the symbol of a filter. The symbol refers to the filter, which would never
/// be freed if it referred back.
#[derive(Debug)]
pub struct FilterId {
    pub name: Rc<str>,
    /// See [`Symbol::same`](crate::conf::Symbol::same).
    same: Rc<Cell<bool>>,
}
impl FilterId {
    pub fn new(sym: &SymRef) -> FilterId {
        FilterId { name: sym.name.clone(), same: sym.same.clone() }
    }
}

bitflags::bitflags! {
    /// Checks sharing one authorization table. A session check also reads
    /// the original path and receiving peer, independent of policy edits.
    #[derive(Clone, Copy)]
    pub struct RpkiChecks: u8 {
        const QUERY = 1;
        const SESSION = 2;
    }
}

/// Filter of a channel.
#[derive(Clone, Debug, Default)]
pub enum FilterRef {
    /// `all`
    #[default]
    Accept,
    /// `none`
    Reject,
    /// Not configured, for BGP which requires an explicit policy.
    Undef,
    Filter(Rc<Filter>),
}

impl FilterRef {
    /// `filter_name`
    pub fn name(&self) -> String {
        match self {
            FilterRef::Accept => "ACCEPT".into(),
            FilterRef::Reject => "REJECT".into(),
            FilterRef::Undef => "UNDEF".into(),
            FilterRef::Filter(f) => f.id.as_ref().map_or("(unnamed)".into(), |s| s.name.to_string()),
        }
    }
    /// May the filter change attributes of routes which it accepts?
    pub fn changes_routes(&self) -> bool {
        matches!(self, FilterRef::Filter(f) if f.root.changes_route())
    }
    /// Does the filter use ROA or ASPA tables?
    pub fn uses_rpki(&self) -> bool {
        matches!(self, FilterRef::Filter(f) if f.root.uses_rpki())
    }
    /// ROA and ASPA tables used by the filter.
    pub fn roa_tables(&self) -> Vec<Rc<TableConfig>> {
        match self {
            FilterRef::Filter(f) => f.root.roa_tables(),
            _ => vec![],
        }
    }
    /// One subscription per table, including all kinds of validation using it.
    pub fn rpki_sources(&self) -> Vec<(Rc<TableConfig>, RpkiChecks)> {
        match self {
            FilterRef::Filter(f) => f.root.rpki_sources(),
            _ => vec![],
        }
    }
    /// Is the filter `o` of the new configuration the same as this one of the
    /// running configuration (`filter_same`)?
    pub fn same(&self, o: &FilterRef) -> bool {
        match (self, o) {
            (FilterRef::Filter(a), FilterRef::Filter(b)) => {
                Rc::ptr_eq(a, b)
                    || match (&a.id, &b.id) {
                        (Some(x), Some(y)) => x.name == y.name && y.same.get(),
                        (None, None) => a.root.same(&b.root),
                        _ => false,
                    }
            }
            _ => std::mem::discriminant(self) == std::mem::discriminant(o),
        }
    }
}

/// Result of a filter, ordered like `F_ACCEPT` < `F_REJECT` < `F_ERROR`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum FilterResult {
    Accept,
    Reject,
    Error,
}

impl Core {
    /// Run policy on an input or its local replay. A pipe can carry the same
    /// attributes but is not the receiving BGP channel.
    pub(crate) fn f_run_import(&self, ch: ChannelId, f: &Filter, n: &NetAddr, r: &mut Rte) -> FilterResult {
        if f.root.uses_aspa_session() && self.channels[ch].proto == r.src.proto && r.attrs.source == Rts::Bgp
        {
            if let Some(input) = interp::Received::new(r) {
                return self.f_run_route(f, (n, RouteArg::Import(r, &input)), &[], false);
            }
        }
        self.f_run_args(f, n, r, &[], false)
    }

    /// Run a filter on a route, which it may modify (`f_run`). `silent`
    /// suppresses messages, as for repeated evaluation.
    pub fn f_run(&self, f: &FilterRef, n: &NetAddr, r: &mut Rte, silent: bool) -> FilterResult {
        match f {
            FilterRef::Accept => FilterResult::Accept,
            FilterRef::Reject | FilterRef::Undef => FilterResult::Reject,
            FilterRef::Filter(f) => self.f_run_args(f, n, r, &[], silent),
        }
    }
    /// The same for a route which is copied only when the filter changes it. Most of
    /// export filters do that seldom.
    pub fn f_run_shared(&self, f: &FilterRef, n: &NetAddr, r: &mut Cow<'_, Rte>, silent: bool) -> FilterResult {
        match f {
            FilterRef::Accept => FilterResult::Accept,
            FilterRef::Reject | FilterRef::Undef => FilterResult::Reject,
            FilterRef::Filter(f) => self.f_run_route(f, (n, RouteArg::Shared(r)), &[], silent),
        }
    }

    /// Run an export filter of the channel.
    pub(crate) fn f_with_export<R>(&self, ch: ChannelId, run: impl FnOnce(&Core) -> R) -> R {
        let previous = self.rt.export_to.replace(ch);
        let r = run(self);
        self.rt.export_to.set(previous);
        r
    }
    /// Run a filter with arguments in its first variables. A block of routes is also
    /// available as `routes` in called functions and filters defined elsewhere.
    pub fn f_run_args(&self, f: &Filter, n: &NetAddr, r: &mut Rte, args: &[Val], silent: bool) -> FilterResult {
        self.f_run_route(f, (n, RouteArg::Own(r)), args, silent)
    }
    fn f_run_route(&self, f: &Filter, r: (&NetAddr, RouteArg), args: &[Val], silent: bool) -> FilterResult {
        let mode = if silent { EvalMode::Silent } else { EvalMode::Runtime };
        match interp::run(self, &f.root, Some(r), args, mode) {
            Err(res) => res,
            Ok(_) => {
                if !silent {
                    let name = f.id.as_ref().map_or("(unnamed)", |s| &s.name);
                    let msg = format_args!("Filter {name} did not return accept nor reject. Make up your mind");
                    interp::log_error(msg);
                }
                FilterResult::Error
            }
        }
    }

    /// Evaluate an expression with an optional route and arguments
    /// (`f_eval_rte`). Explicit `accept` or `reject` is returned as an error.
    pub fn f_eval_rte(
        &self,
        l: &Line,
        r: Option<(&NetAddr, &mut Rte)>,
        args: &[Val],
    ) -> Result<Val, FilterResult> {
        interp::run(self, l, r.map(|(n, r)| (n, RouteArg::Own(r))), args, EvalMode::Runtime)
    }

    /// Evaluate a constant expression (`f_eval`).
    pub fn f_eval(&self, l: &Line) -> Result<Val, FilterResult> {
        self.f_eval_rte(l, None, &[])
    }

    /// Write all filters in readable form (`filters_dump_all`).
    pub fn filters_dump_all(&self, out: &mut Dump<'_>) {
        use std::fmt::Write;
        for s in self.config.iter().flat_map(|c| c.root_scope.order.borrow().clone()) {
            if let SymClass::Filter(Some(f)) = &*s.class.borrow() {
                let _ = writeln!(out, "Named filter {}:", s.name);
                f.root.dump(out);
            }
        }
        for c in self.proto_order.iter().filter_map(|p| self.protos.get(*p)).flat_map(|p| p.channels.iter()) {
            let Some(c) = self.channels.get(*c) else { continue };
            let proto = self.protos.get(c.proto).map_or("?", |p| &*p.name);
            for (dir, f) in [("import", &c.in_filter), ("export", &c.out_filter)] {
                let _ = writeln!(out, "Protocol {proto}, channel {}, {dir}: {}", c.name, f.name());
                if let FilterRef::Filter(f) = f {
                    if f.id.is_none() {
                        f.root.dump(out);
                    }
                }
            }
        }
    }
}

/// Constants of enumeration types. Those missing in BIRD 2.20 are marked.
const ENUM_CONSTANTS: &[(&str, Ty, u32)] = &[
    ("NET_IP4", Ty::EnumNetType, NetType::Ip4 as u32),
    ("NET_IP6", Ty::EnumNetType, NetType::Ip6 as u32),
    ("NET_VPN4", Ty::EnumNetType, NetType::Vpn4 as u32),
    ("NET_VPN6", Ty::EnumNetType, NetType::Vpn6 as u32),
    ("NET_ROA4", Ty::EnumNetType, NetType::Roa4 as u32),
    ("NET_ROA6", Ty::EnumNetType, NetType::Roa6 as u32),
    ("NET_FLOW4", Ty::EnumNetType, NetType::Flow4 as u32),
    ("NET_FLOW6", Ty::EnumNetType, NetType::Flow6 as u32),
    ("NET_IP6_SADR", Ty::EnumNetType, NetType::Ip6Sadr as u32),
    ("NET_ETH", Ty::EnumNetType, NetType::Eth as u32),
    ("NET_MPLS", Ty::EnumNetType, NetType::Mpls as u32),
    ("NET_ASPA", Ty::EnumNetType, NetType::Aspa as u32),
    ("NET_EVPN", Ty::EnumNetType, NetType::Evpn as u32),
    ("NET_NEIGHBOR", Ty::EnumNetType, NetType::Neighbor as u32),
    ("NET_EVPN_EAD", Ty::EnumNetEvpnType, 1),
    ("NET_EVPN_MAC", Ty::EnumNetEvpnType, 2),
    ("NET_EVPN_IMET", Ty::EnumNetEvpnType, 3),
    ("NET_EVPN_ES", Ty::EnumNetEvpnType, 4),
    // Not in BIRD 2.20
    ("NET_EVPN_PREFIX", Ty::EnumNetEvpnType, 5),
    ("RTS_STATIC", Ty::EnumRts, Rts::Static as u32),
    ("RTS_INHERIT", Ty::EnumRts, Rts::Inherit as u32),
    ("RTS_DEVICE", Ty::EnumRts, Rts::Device as u32),
    ("RTS_STATIC_DEVICE", Ty::EnumRts, Rts::StaticDevice as u32),
    ("RTS_REDIRECT", Ty::EnumRts, Rts::Redirect as u32),
    ("RTS_RIP", Ty::EnumRts, Rts::Rip as u32),
    ("RTS_OSPF", Ty::EnumRts, Rts::Ospf as u32),
    ("RTS_OSPF_IA", Ty::EnumRts, Rts::OspfIa as u32),
    ("RTS_OSPF_EXT1", Ty::EnumRts, Rts::OspfExt1 as u32),
    ("RTS_OSPF_EXT2", Ty::EnumRts, Rts::OspfExt2 as u32),
    ("RTS_BGP", Ty::EnumRts, Rts::Bgp as u32),
    ("RTS_PIPE", Ty::EnumRts, Rts::Pipe as u32),
    ("RTS_BABEL", Ty::EnumRts, Rts::Babel as u32),
    ("RTS_RPKI", Ty::EnumRts, Rts::Rpki as u32),
    ("RTS_L3VPN", Ty::EnumRts, Rts::L3vpn as u32),
    ("RTS_AGGREGATED", Ty::EnumRts, Rts::Aggregated as u32),
    // New
    ("RTS_PERF", Ty::EnumRts, Rts::Perf as u32),
    ("RTS_RADV", Ty::EnumRts, Rts::Radv as u32),
    ("RTS_BRIDGE", Ty::EnumRts, Rts::Bridge as u32),
    ("RTS_EVPN", Ty::EnumRts, Rts::Evpn as u32),
    ("RTS_LDP", Ty::EnumRts, Rts::Ldp as u32),
    ("RTS_RSVP", Ty::EnumRts, Rts::Rsvp as u32),
    ("RTS_SR", Ty::EnumRts, Rts::Sr as u32),
    ("RTS_SRV6", Ty::EnumRts, Rts::Srv6 as u32),
    ("RTS_INDIRECT", Ty::EnumRts, Rts::Indirect as u32),
    ("SCOPE_HOST", Ty::EnumScope, Scope::Host as u32),
    ("SCOPE_LINK", Ty::EnumScope, Scope::Link as u32),
    ("SCOPE_SITE", Ty::EnumScope, Scope::Site as u32),
    ("SCOPE_ORGANIZATION", Ty::EnumScope, Scope::Organization as u32),
    ("SCOPE_UNIVERSE", Ty::EnumScope, Scope::Universe as u32),
    ("SCOPE_UNDEFINED", Ty::EnumScope, Scope::Undefined as u32),
    ("RTD_UNICAST", Ty::EnumRtd, Rtd::Unicast as u32),
    ("RTD_BLACKHOLE", Ty::EnumRtd, Rtd::Blackhole as u32),
    ("RTD_UNREACHABLE", Ty::EnumRtd, Rtd::Unreachable as u32),
    ("RTD_PROHIBIT", Ty::EnumRtd, Rtd::Prohibit as u32),
    ("ROA_UNKNOWN", Ty::EnumRoa, 0),
    ("ROA_VALID", Ty::EnumRoa, 1),
    ("ROA_INVALID", Ty::EnumRoa, 2),
    ("ASPA_UNKNOWN", Ty::EnumAspa, 0),
    ("ASPA_VALID", Ty::EnumAspa, 1),
    ("ASPA_INVALID", Ty::EnumAspa, 2),
    ("AF_IPV4", Ty::EnumAf, 1),
    ("AF_IPV6", Ty::EnumAf, 2),
    ("MPLS_POLICY_NONE", Ty::EnumMplsPolicy, 0),
    ("MPLS_POLICY_STATIC", Ty::EnumMplsPolicy, 1),
    ("MPLS_POLICY_PREFIX", Ty::EnumMplsPolicy, 2),
    ("MPLS_POLICY_AGGREGATE", Ty::EnumMplsPolicy, 3),
    ("MPLS_POLICY_VRF", Ty::EnumMplsPolicy, 4),
    ("ORIGIN_IGP", Ty::EnumBgpOrigin, 0),
    ("ORIGIN_EGP", Ty::EnumBgpOrigin, 1),
    ("ORIGIN_INCOMPLETE", Ty::EnumBgpOrigin, 2),
    ("RA_PREF_LOW", Ty::EnumRaPreference, 0x18),
    ("RA_PREF_MEDIUM", Ty::EnumRaPreference, 0x00),
    ("RA_PREF_HIGH", Ty::EnumRaPreference, 0x08),
    ("KBR_SRC_BIRD", Ty::EnumKbrSource, 0),
    ("KBR_SRC_LOCAL", Ty::EnumKbrSource, 1),
    ("KBR_SRC_STATIC", Ty::EnumKbrSource, 2),
    ("KBR_SRC_DYNAMIC", Ty::EnumKbrSource, 3),
];

/// Value of a constant of an enumeration type by its name.
pub fn enum_constant(name: &str) -> Option<Val> {
    // Few other names begin with a capital letter.
    if !name.starts_with(|c: char| c.is_ascii_uppercase()) {
        return None;
    }
    ENUM_CONSTANTS.iter().find(|c| c.0 == name).map(|c| Val::Enum(c.1, c.2))
}

/// Find functions and filters equal to those of the old configuration
/// (`filter_commit`). Definitions precede uses, so called functions are
/// compared before their callers.
pub(crate) fn filter_commit(new: &Config, old: Option<&Config>) {
    let order = new.root_scope.order.borrow().clone();
    for sym in order {
        let prev = old.and_then(|o| o.root_scope.namesake(&sym));
        let same = match (&*sym.class.borrow(), prev.as_ref().map(|p| p.class.borrow()).as_deref()) {
            (SymClass::Function(a), Some(SymClass::Function(b))) => {
                let same = Rc::ptr_eq(a, b) || a.same(b);
                a.link(same.then_some(b));
                same
            }
            (SymClass::Filter(Some(a)), Some(SymClass::Filter(Some(b)))) => a.root.same(&b.root),
            _ => false,
        };
        sym.same.set(same);
    }
}

impl Val {
    pub fn ty(&self) -> Ty {
        match self {
            Val::Void => Ty::Void,
            Val::Int(_) => Ty::Int,
            Val::Bool(_) => Ty::Bool,
            Val::Pair(_) => Ty::Pair,
            Val::Quad(_) => Ty::Quad,
            Val::Enum(t, _) => *t,
            Val::Ip(_) => Ty::Ip,
            Val::Net(_) => Ty::Net,
            Val::Rd(_) => Ty::Rd,
            Val::Mac(_) => Ty::Mac,
            Val::String(_) => Ty::String,
            Val::Bytestring(_) => Ty::Bytestring,
            Val::Path(_) => Ty::Path,
            Val::PathMask(_) => Ty::PathMask,
            Val::PathMaskItem(_) => Ty::PathMaskItem,
            Val::Clist(_) => Ty::Clist,
            Val::Eclist(_) => Ty::Eclist,
            Val::Lclist(_) => Ty::Lclist,
            Val::Ec(_) => Ty::Ec,
            Val::Lc(_) => Ty::Lc,
            Val::Set(_) => Ty::Set,
            Val::PrefixSet(_) => Ty::PrefixSet,
            Val::Route(_) => Ty::Route,
            Val::RoutesBlock(_) => Ty::RoutesBlock,
        }
    }
}
