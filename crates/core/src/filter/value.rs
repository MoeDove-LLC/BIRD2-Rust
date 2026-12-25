//! Operations on values of the filter language (`filter/data.c`).

use super::methods::Failure;
use super::{Intervals, PathMask, PathMaskItem, Ty, Val};
use crate::attrs::Adata;
use crate::sets::{self, Lc, SetItem};
use crate::{aspath, Core};
use bird_lib::patmatch::patmatch;
use bird_lib::{Ip4, NetAddr, NetType};
use std::cmp::Ordering;
use std::fmt;
use std::rc::Rc;

thread_local! {
    static EMPTIED: Adata = Adata::empty();
}

/// The empty list which stands for an undefined path or community list
/// (`null_adata`). Operations keep it as long as they change nothing.
pub fn null_adata() -> Adata {
    Adata::new()
}
/// Defined list without items: one which became empty, or an attribute of a route.
pub(super) fn emptied() -> Adata {
    EMPTIED.with(Adata::clone)
}
/// Result of an operation which leaves out some items of the old list.
pub(super) fn shortened(old: &Adata, new: Adata) -> Adata {
    if new.len() == old.len() {
        old.clone()
    } else if new.is_empty() {
        emptied()
    } else {
        new
    }
}

impl Ty {
    /// Types usable after `enum` in configuration.
    pub(super) const ENUMS: [Ty; 12] = [
        Ty::EnumRts,
        Ty::EnumBgpOrigin,
        Ty::EnumScope,
        Ty::EnumRtd,
        Ty::EnumRoa,
        Ty::EnumAspa,
        Ty::EnumNetType,
        Ty::EnumRaPreference,
        Ty::EnumAf,
        Ty::EnumMplsPolicy,
        Ty::EnumNetEvpnType,
        Ty::EnumKbrSource,
    ];

    /// `f_type_name`
    pub fn name(self) -> &'static str {
        match self {
            Ty::Void => "void",
            Ty::None => "none",
            Ty::Int => "int",
            Ty::Bool => "bool",
            Ty::Pair => "pair",
            Ty::Quad => "quad",
            Ty::Ip => "ip",
            Ty::Net => "prefix",
            Ty::String => "string",
            Ty::PathMask => "bgpmask",
            Ty::Path => "bgppath",
            Ty::Clist => "clist",
            Ty::Ec => "ec",
            Ty::Eclist => "eclist",
            Ty::Lc => "lc",
            Ty::Lclist => "lclist",
            Ty::Rd => "rd",
            Ty::PathMaskItem => "bgpmask item",
            Ty::Bytestring => "bytestring",
            Ty::Mac => "mac",
            Ty::EnumRts => "enum rts",
            Ty::EnumBgpOrigin => "enum bgp_origin",
            Ty::EnumScope => "enum scope",
            Ty::EnumRtd => "enum rtd",
            Ty::EnumRoa => "enum roa",
            Ty::EnumAspa => "enum aspa",
            Ty::EnumNetType => "enum net_type",
            Ty::EnumRaPreference => "enum ra_preference",
            Ty::EnumAf => "enum af",
            Ty::EnumMplsPolicy => "enum mpls_policy",
            Ty::EnumNetEvpnType => "enum net_evpn_type",
            Ty::EnumKbrSource => "enum kbr_source",
            Ty::EnumEmpty => "opaque",
            Ty::Route => "route",
            Ty::RoutesBlock => "block of routes",
            Ty::Set | Ty::PrefixSet => "set",
        }
    }

    pub fn is_enum(self) -> bool {
        (0x30..=0x3f).contains(&(self as u8))
    }

    /// Type of elements in `for` (`f_type_element_type`).
    pub(super) fn element(self) -> Option<Ty> {
        Some(match self {
            Ty::Path => Ty::Int,
            Ty::Clist => Ty::Pair,
            Ty::Eclist => Ty::Ec,
            Ty::Lclist => Ty::Lc,
            Ty::RoutesBlock => Ty::Route,
            _ => return None,
        })
    }

    /// May a value of the type be an element of a set (`f_valid_set_type`)?
    pub(super) fn is_set_element(self) -> bool {
        self.is_enum()
            || matches!(self, Ty::Int | Ty::Pair | Ty::Quad | Ty::Ip | Ty::Ec | Ty::Lc | Ty::Rd | Ty::Mac)
    }

    /// Initial value of a variable (`val_empty`).
    pub(super) fn empty(self) -> Val {
        match self {
            Ty::Path => Val::Path(null_adata()),
            Ty::Clist => Val::Clist(null_adata()),
            Ty::Eclist => Val::Eclist(null_adata()),
            Ty::Lclist => Val::Lclist(null_adata()),
            _ => Val::Void,
        }
    }
}

fn mask_item_same(a: &PathMaskItem, b: &PathMaskItem) -> bool {
    use PathMaskItem::*;
    match (a, b) {
        (Asn(a), Asn(b)) => a == b,
        (Range(a, b), Range(c, d)) => (a, b) == (c, d),
        (Set(a), Set(b)) => Intervals::same(a.as_ref(), b.as_ref()),
        _ => std::mem::discriminant(a) == std::mem::discriminant(b),
    }
}

/// Value of a number compared with, or stored in a community list.
fn word(v: &Val) -> Option<u32> {
    match v {
        Val::Int(i) | Val::Pair(i) | Val::Quad(i) => Some(*i),
        Val::Ip(a) if a.is_ip4() => Some(a.to_ip4().0),
        _ => None,
    }
}

impl Val {
    /// The same value as a quad or an IPv4 address, if it is the other one and
    /// `want` is the type needed.
    pub(super) fn convert(&self, want: Ty) -> Option<Val> {
        match (self, want) {
            (Val::Ip(a), Ty::Quad) if a.is_ip4() => Some(Val::Quad(a.to_ip4().0)),
            (Val::Quad(q), Ty::Ip) => Some(Val::Ip(Ip4(*q).into())),
            _ => None,
        }
    }

    /// Nothing has to be done at the end of the value.
    #[inline]
    pub(super) fn is_plain(&self) -> bool {
        matches!(
            self,
            Val::Void
                | Val::Int(_)
                | Val::Bool(_)
                | Val::Pair(_)
                | Val::Quad(_)
                | Val::Enum(..)
                | Val::Ip(_)
                | Val::Rd(_)
                | Val::Mac(_)
                | Val::Ec(_)
                | Val::Lc(_)
                | Val::Net(NetAddr::Ip4 { .. } | NetAddr::Ip6 { .. })
        )
    }

    /// The same as `clone`, but faster for simple values.
    #[inline(always)]
    pub(super) fn copy(&self) -> Val {
        match self {
            Val::Int(i) => Val::Int(*i),
            Val::Bool(b) => Val::Bool(*b),
            Val::Pair(p) => Val::Pair(*p),
            v => v.clone(),
        }
    }

    /// False for missing attributes and uninitialised variables.
    pub fn is_defined(&self) -> bool {
        match self {
            Val::Void => false,
            Val::Path(a) | Val::Clist(a) | Val::Eclist(a) | Val::Lclist(a) => !a.is_null(),
            _ => true,
        }
    }

    /// `val_compare`; `None` for incomparable values. The order is also used
    /// to build and search sets.
    pub fn compare(&self, o: &Val) -> Option<Ordering> {
        Some(match (self, o) {
            (Val::Void, Val::Void) => Ordering::Equal,
            // The label "else" of a case is void
            (Val::Void, _) => Ordering::Less,
            (_, Val::Void) => Ordering::Greater,
            // IPv4 addresses and quads are the same thing
            (Val::Quad(a), Val::Ip(b)) if b.is_ip4() => a.cmp(&b.to_ip4().0),
            (Val::Ip(a), Val::Quad(b)) if a.is_ip4() => a.to_ip4().0.cmp(b),
            (Val::Int(a), Val::Int(b)) | (Val::Pair(a), Val::Pair(b)) | (Val::Quad(a), Val::Quad(b)) => a.cmp(b),
            (Val::Enum(t, a), Val::Enum(u, b)) if t == u => a.cmp(b),
            (Val::Bool(a), Val::Bool(b)) => a.cmp(b),
            (Val::Ec(a), Val::Ec(b)) => a.cmp(b),
            (Val::Rd(a), Val::Rd(b)) => a.cmp(b),
            (Val::Lc(a), Val::Lc(b)) => a.cmp(b),
            (Val::Ip(a), Val::Ip(b)) => a.cmp(b),
            (Val::Mac(a), Val::Mac(b)) => a.cmp(b),
            (Val::Net(a), Val::Net(b)) => a.cmp(b),
            (Val::String(a), Val::String(b)) => a.cmp(b),
            (Val::Path(a), Val::Path(b)) => aspath::compare(a, b),
            _ => return None,
        })
    }

    /// `val_same`; values of different types are different.
    pub fn same(&self, o: &Val) -> bool {
        if let Some(r) = self.compare(o) {
            return r == Ordering::Equal;
        }
        match (self, o) {
            (Val::Bytestring(a), Val::Bytestring(b))
            | (Val::Clist(a), Val::Clist(b))
            | (Val::Eclist(a), Val::Eclist(b))
            | (Val::Lclist(a), Val::Lclist(b)) => a == b,
            (Val::PathMask(a), Val::PathMask(b)) => {
                a.len() == b.len() && a.iter().zip(&**b).all(|(a, b)| mask_item_same(a, b))
            }
            (Val::PathMaskItem(a), Val::PathMaskItem(b)) => mask_item_same(a, b),
            (Val::Set(a), Val::Set(b)) => Intervals::same(a.as_ref(), b.as_ref()),
            (Val::PrefixSet(a), Val::PrefixSet(b)) => Rc::ptr_eq(a, b) || a.same(b),
            (Val::Route(None), Val::Route(None)) => true,
            // The same route may have been taken out of a block repeatedly
            (Val::Route(Some(a)), Val::Route(Some(b))) => {
                Rc::ptr_eq(a, b)
                    || a.0 == b.0
                        && a.1.id == b.1.id
                        && Rc::ptr_eq(&a.1.src, &b.1.src)
                        && Rc::ptr_eq(&a.1.attrs, &b.1.attrs)
            }
            (Val::RoutesBlock(a), Val::RoutesBlock(b)) => Rc::ptr_eq(a, b),
            _ => false,
        }
    }

    /// Operator `~` (`val_in_range`); `None` when it has no meaning for the
    /// pair of types.
    pub(super) fn matches(&self, set: &Val) -> Option<bool> {
        Some(match (self, set) {
            (Val::Path(p), Val::PathMask(m)) => aspath::matches(p, m),
            (Val::Int(i), Val::Path(p)) => aspath::contains(p, *i, 1),
            (Val::Ec(e), Val::Eclist(l)) => sets::contains(l, *e),
            (Val::Lc(e), Val::Lclist(l)) => sets::contains(l, *e),
            (Val::String(s), Val::String(p)) => patmatch(p, s),
            (Val::Ip(a), Val::Net(n)) => n.contains(*a),
            (Val::Net(a), Val::Net(n)) => a.is_in(n),
            (Val::Net(n), Val::PrefixSet(t)) => t.match_net(n),
            (v, Val::Clist(l)) => sets::contains(l, word(v)?),
            (_, Val::Set(None)) => false,
            (v, Val::Set(Some(t))) => match v {
                Val::Clist(l) if has_words(t) => sets::iter(l).any(|w| contains_word(t, w)),
                Val::Eclist(l) if t.ty() == Ty::Ec => sets::iter(l).any(|e| t.contains_ec(e)),
                Val::Lclist(l) if t.ty() == Ty::Lc => sets::iter(l).any(|e| t.contains_lc(e)),
                Val::Path(p) if t.ty() == Ty::Int => aspath::match_set(p, t),
                v if v.ty() == t.ty() => t.contains(v),
                Val::Quad(_) if t.ty() == Ty::Ip => t.contains(v),
                Val::Ip(_) if t.ty() == Ty::Quad => t.contains(v),
                _ => return None,
            },
            _ => return None,
        })
    }
}

/// May the set contain items of a community list (`clist_set_type`)?
fn has_words(t: &Intervals) -> bool {
    matches!(t.ty(), Ty::Int | Ty::Pair | Ty::Quad | Ty::Ip)
}
fn contains_word(t: &Intervals, w: u32) -> bool {
    if t.ty() == Ty::Ip {
        t.contains(&Val::Quad(w))
    } else {
        t.contains_word(w)
    }
}

fn retain<T: SetItem + 'static>(list: &Adata, keep: impl Fn(T) -> bool) -> Adata {
    if sets::iter(list).all(&keep) {
        return list.clone();
    }
    shortened(list, sets::from_iter(sets::iter(list).filter(|&x| keep(x))))
}

/// Keep (`pos`) or delete items of the list which are in a set or in another
/// list (`clist_filter`).
pub(super) fn clist_filter(list: &Adata, set: &Val, pos: bool) -> Result<Val, Failure> {
    Ok(Val::Clist(match set {
        Val::Clist(s) => retain(list, |x: u32| sets::contains(s, x) == pos),
        Val::Set(Some(t)) if has_words(t) => retain(list, |x| contains_word(t, x) == pos),
        Val::Set(Some(_)) => return Err(Failure::SetType),
        _ => retain(list, |_: u32| !pos),
    }))
}

/// `eclist_filter`
pub(super) fn eclist_filter(list: &Adata, set: &Val, pos: bool) -> Result<Val, Failure> {
    Ok(Val::Eclist(match set {
        Val::Eclist(s) => retain(list, |x: u64| sets::contains(s, x) == pos),
        Val::Set(Some(t)) if t.ty() == Ty::Ec => retain(list, |x| t.contains_ec(x) == pos),
        Val::Set(Some(_)) => return Err(Failure::SetType),
        _ => retain(list, |_: u64| !pos),
    }))
}

/// `lclist_filter`
pub(super) fn lclist_filter(list: &Adata, set: &Val, pos: bool) -> Result<Val, Failure> {
    Ok(Val::Lclist(match set {
        Val::Lclist(s) => retain(list, |x: Lc| sets::contains(s, x) == pos),
        Val::Set(Some(t)) if t.ty() == Ty::Lc => retain(list, |x| t.contains_lc(x) == pos),
        Val::Set(Some(_)) => return Err(Failure::SetType),
        _ => retain(list, |_: Lc| !pos),
    }))
}

/// `as_path_filter` with a check of the type of the set.
pub(super) fn path_filter(path: &Adata, set: &Val, pos: bool) -> Result<Val, Failure> {
    match set {
        Val::Set(Some(t)) if t.ty() != Ty::Int => return Err(Failure::SetType),
        // Nothing to delete, keep also an undefined path
        Val::Set(None) if !pos => return Ok(Val::Path(path.clone())),
        _ => {}
    }
    Ok(Val::Path(shortened(path, aspath::filter(path, set, pos))))
}

/// Maximal length of a prefix in a network of the type, as used by prefix
/// patterns.
pub(super) fn max_pxlen(t: NetType) -> u8 {
    if t == NetType::Ip4 { 32 } else { 128 }
}

fn format_mask(f: &mut fmt::Formatter<'_>, mask: &PathMask) -> fmt::Result {
    f.write_str("[= ")?;
    let mut plus = false;
    for i in mask {
        match i {
            PathMaskItem::Asn(a) => write!(f, "{a} ")?,
            PathMaskItem::Question => f.write_str("? ")?,
            PathMaskItem::Asterisk => f.write_str("* ")?,
            PathMaskItem::Range(a, b) => write!(f, "{a}..{b} ")?,
            PathMaskItem::Set(s) => write!(f, "{} ", Intervals::format(s.as_ref()))?,
            // Stored before the repeated item, written after it
            PathMaskItem::Loop => {
                plus = true;
                continue;
            }
        }
        if std::mem::take(&mut plus) {
            f.write_str("+ ")?;
        }
    }
    f.write_str("=]")
}

fn list<T: SetItem + 'static>(set: &[u8], item: fn(T) -> String) -> String {
    sets::iter(set).map(item).collect::<Vec<_>>().join(" ")
}

/// `val_format`. Routes are printed without the names of their channels, use
/// [`Core::format_val`] where they matter.
impl fmt::Display for Val {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Val::Void => f.write_str("(void)"),
            Val::Bool(b) => f.write_str(if *b { "TRUE" } else { "FALSE" }),
            Val::Int(i) => write!(f, "{i}"),
            Val::String(s) => f.write_str(s),
            Val::Bytestring(b) => write!(f, "{}", bird_lib::bytes::Hex(b)),
            Val::Ip(a) => write!(f, "{a}"),
            Val::Net(n) => write!(f, "{n}"),
            Val::Pair(p) => f.write_str(&sets::format_community(*p)),
            Val::Quad(q) => write!(f, "{}", Ip4(*q)),
            Val::Ec(e) => f.write_str(&sets::format_ec(*e)),
            Val::Lc(l) => f.write_str(&sets::format_lc(*l)),
            Val::Rd(r) => write!(f, "{r}"),
            Val::Mac(m) => write!(f, "{m}"),
            Val::PrefixSet(t) => f.write_str(&t.format()),
            Val::Set(t) => f.write_str(&Intervals::format(t.as_ref())),
            Val::Enum(t, v) => write!(f, "(enum {:x}){v}", *t as u8),
            Val::Path(p) => write!(f, "(path {})", aspath::format(p)),
            Val::Clist(l) => write!(f, "(clist {})", list(l, sets::format_community)),
            Val::Eclist(l) => write!(f, "(eclist {})", list(l, sets::format_ec)),
            Val::Lclist(l) => write!(f, "(lclist {})", list(l, sets::format_lc)),
            Val::PathMask(m) => format_mask(f, m),
            Val::PathMaskItem(_) => write!(f, "[unknown type {:x}]", Ty::PathMaskItem as u8),
            Val::Route(None) => f.write_str("[No route]"),
            Val::Route(Some(r)) => {
                write!(f, "Route [{}] to {} via {}", r.1.src.global_id, r.0, r.1.src.proto_name.borrow())
            }
            Val::RoutesBlock(rs) => {
                f.write_str("Block of routes:")?;
                for (i, r) in rs.iter().enumerate() {
                    let sep = if i > 0 { ";" } else { "" };
                    let src = &r.1.src;
                    write!(f, "{sep} {i}: Route [{}] to {} via {}", src.global_id, r.0, src.proto_name.borrow())?;
                }
                Ok(())
            }
        }
    }
}

impl Core {
    fn format_route(&self, n: &NetAddr, r: &crate::table::Rte) -> String {
        let proto = self.protos.get(r.sender_proto(self)).map_or("?".into(), |p| p.name.to_string());
        let channel = self.channels.get(r.sender(self)).map_or("?".into(), |c| c.name.to_string());
        format!("Route [{}] to {n} from {proto}.{channel} via {}", r.src.global_id, r.src.proto_name.borrow())
    }

    /// Text of a value as printed by filters (`val_format`).
    pub fn format_val(&self, v: &Val) -> String {
        match v {
            Val::Route(Some(r)) => self.format_route(&r.0, &r.1),
            Val::RoutesBlock(rs) => {
                let mut s = String::from("Block of routes:");
                for (i, r) in rs.iter().enumerate() {
                    s += &format!("{} {i}: {}", if i > 0 { ";" } else { "" }, self.format_route(&r.0, &r.1));
                }
                s
            }
            _ => v.to_string(),
        }
    }
}
