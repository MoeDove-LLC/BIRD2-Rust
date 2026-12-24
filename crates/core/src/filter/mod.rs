//! Filters: values, attributes and entry points (`filter/filter.c`,
//! `filter/data.c`).

pub mod interp;
mod methods;
pub mod parse;
pub mod tree;
mod value;

pub use interp::{Function, Line};
pub use tree::Tree;
pub use value::null_adata;

use crate::attrs::{Adata, EaCode, EaType};
use crate::conf::SymRef;
use crate::sets::Lc;
use crate::table::Rte;
use crate::trie::Trie;
use crate::Core;
use bird_lib::{IpAddr, MacAddr, NetAddr, Rd};
use std::rc::Rc;

/// Type of a value, numerically equal to `T_*`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[repr(u8)]
pub enum Ty {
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
#[derive(Clone, Debug, Default)]
pub enum Val {
    #[default]
    Void,
    Int(u32),
    Bool(bool),
    Pair(u32),
    Quad(u32),
    Enum(Ty, u32),
    Ip(IpAddr),
    Net(NetAddr),
    Rd(Rd),
    Mac(MacAddr),
    String(Rc<str>),
    Bytestring(Adata),
    Path(Adata),
    PathMask(Rc<PathMask>),
    PathMaskItem(Box<PathMaskItem>),
    Clist(Adata),
    Eclist(Adata),
    Lclist(Adata),
    Ec(u64),
    Lc(Lc),
    /// `None` is the empty set.
    Set(Option<Rc<Tree>>),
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
    Expr(Line),
    Range(u32, u32),
    Set(Option<Rc<Tree>>),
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
impl AttrDef {
    pub const fn new(name: &'static str, ty: EaType, f_type: Ty, code: EaCode) -> AttrDef {
        AttrDef {
            name,
            attr: DynAttr { ty, f_type, code, bit: None, flags: 0, readonly: false },
            use_instead: None,
        }
    }
    pub const fn flags(mut self, flags: u8) -> AttrDef {
        self.attr.flags = flags;
        self
    }
    pub const fn bit(mut self, bit: u8) -> AttrDef {
        self.attr.bit = Some(bit);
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
    pub sym: Option<SymRef>,
    pub root: Line,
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
            FilterRef::Filter(f) => f.sym.as_ref().map_or("(unnamed)".into(), |s| s.name.to_string()),
        }
    }
    /// ROA and ASPA tables used by the filter.
    pub fn roa_tables(&self) -> Vec<Rc<crate::table::TableConfig>> {
        match self {
            FilterRef::Filter(f) => f.root.roa_tables(),
            _ => vec![],
        }
    }
    /// Same behaviour, even for filters of different configurations
    /// (`filter_same`).
    pub fn same(&self, o: &FilterRef) -> bool {
        match (self, o) {
            (FilterRef::Filter(a), FilterRef::Filter(b)) => {
                Rc::ptr_eq(a, b)
                    || match (&a.sym, &b.sym) {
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

#[allow(unused_variables)]
impl Core {
    /// Run a filter on a route, which it may modify (`f_run`). `silent`
    /// suppresses messages, as for repeated evaluation.
    pub fn f_run(&self, f: &FilterRef, n: &NetAddr, r: &mut Rte, silent: bool) -> FilterResult {
        todo!()
    }
    /// Evaluate an expression with an optional route and arguments
    /// (`f_eval_rte`).
    pub fn f_eval_rte(
        &self,
        l: &Line,
        r: Option<(&NetAddr, &mut Rte)>,
        args: &[Val],
    ) -> Result<Val, FilterResult> {
        todo!()
    }
    /// Evaluate a constant expression (`f_eval`).
    pub fn f_eval(&self, l: &Line) -> Result<Val, FilterResult> {
        self.f_eval_rte(l, None, &[])
    }
}

/// Mark functions and filters equal to those of the old configuration
/// (`filter_commit`).
pub(crate) fn filter_commit(new: &crate::conf::Config, old: Option<&crate::conf::Config>) {
    let _ = (new, old);
    todo!()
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
