//! Grouping of routes by their attributes, for the protocol `aggregator`.

use super::parse::{dynamic_attr, static_attr, term};
use super::route::StaticAttr;
use super::{DynAttr, FilterResult, Line, Val};
use crate::attrs::{EaType, Nexthop, NumberOrBytesRef, Rta, Rtd};
use crate::conf::lexer::Tok;
use crate::conf::{CfResult, Parser, SymClass};
use crate::table::Rte;
use crate::Core;
use bird_lib::NetAddr;
use smallvec::SmallVec;
use std::rc::Rc;

/// Attribute or expression by which routes are grouped (`aggr_item`).
#[derive(Clone, Debug)]
pub struct RouteKey(Kind);

#[derive(Clone, Debug)]
enum Kind {
    Static(StaticAttr),
    Dynamic(DynAttr),
    Term(Line),
}

/// Values of keys of a route in an unambiguous encoding.
pub type KeyBytes = SmallVec<[u8; 16]>;

/// Problem with an expression, which has no value then.
pub enum KeyError {
    /// Its evaluation failed, which has been logged already.
    Failed,
    /// It has changed the route.
    ModifiesRoute,
    /// The type of its value, which can't be compared.
    Unsupported(&'static str),
}

/// Item of `aggregate on`: an attribute or a term. Constants are ignored and give
/// `None`.
pub fn route_key(p: &mut Parser<'_>) -> CfResult<Option<RouteKey>> {
    if matches!(p.peek_nth(1)?, Tok::Op("," | ";")) {
        if let Some(a) = static_attr(p)? {
            return Ok(Some(RouteKey(Kind::Static(a))));
        }
        if let Some(a) = dynamic_attr(p)? {
            return Ok(Some(RouteKey(Kind::Dynamic(a))));
        }
        if p.at_symbol_known() {
            let s = p.symbol_known()?;
            let class = s.class.borrow();
            return match &*class {
                SymClass::Attribute(a) => Ok(Some(RouteKey(Kind::Dynamic(*a)))),
                SymClass::Constant(_) => Ok(None),
                c => p.err(format!("Can't aggregate on symbol type {}.", c.name())),
            };
        }
    }
    Ok(Some(RouteKey(Kind::Term(term(p)?.line()))))
}

impl RouteKey {
    /// An expression may consult validation tables while forming a group.
    pub fn expression(&self) -> Option<&Line> {
        match &self.0 {
            Kind::Term(line) => Some(line),
            _ => None,
        }
    }
    /// Is it the attribute `net`?
    pub fn is_net(&self) -> bool {
        matches!(self.0, Kind::Static(StaticAttr::Net))
    }
    /// Structural equality, for reconfiguration.
    pub fn same(&self, o: &RouteKey) -> bool {
        match (&self.0, &o.0) {
            (Kind::Static(a), Kind::Static(b)) => a == b,
            (Kind::Dynamic(a), Kind::Dynamic(b)) => a == b,
            (Kind::Term(a), Kind::Term(b)) => a.same(b),
            _ => false,
        }
    }

    /// Append the value of the key for the route. Nothing is appended after an error.
    pub fn write(&self, core: &Core, n: &NetAddr, r: &Rte, out: &mut KeyBytes) -> Result<(), KeyError> {
        match &self.0 {
            Kind::Static(a) => {
                if matches!(a, StaticAttr::Dest | StaticAttr::Gw | StaticAttr::Ifname) {
                    out.push(u8::from(r.attrs.resolution_failed));
                }
                write_val(&a.get(n, r), out).map_err(KeyError::Unsupported)
            }
            Kind::Dynamic(a) => {
                write_attr(a, &r.attrs, out);
                Ok(())
            }
            Kind::Term(l) => {
                let mut copy = r.clone();
                let v = match core.f_eval_rte(l, Some((n, &mut copy)), &[]) {
                    Ok(v) => v,
                    Err(FilterResult::Error) => return Err(KeyError::Failed),
                    // Explicit `accept` or `reject` in a function
                    Err(_) => Val::Void,
                };
                write_val(&v, out).map_err(KeyError::Unsupported)?;
                if Rc::ptr_eq(&copy.attrs, &r.attrs) {
                    Ok(())
                } else {
                    Err(KeyError::ModifiesRoute)
                }
            }
        }
    }
}

fn write_attr(a: &DynAttr, attrs: &Rta, out: &mut KeyBytes) {
    match attrs.eattrs.find(a.code).map(|e| e.val.get()) {
        Some(NumberOrBytesRef::Number(i)) => {
            out.push(1);
            // One flag of a bitfield, or the whole value
            let i = if a.ty == EaType::Bitfield { u32::from(i & a.bit_mask() != 0) } else { i };
            out.extend_from_slice(&i.to_ne_bytes());
        }
        Some(NumberOrBytesRef::Bytes(d)) => write_data(2, d, out),
        // Filters do not distinguish missing and empty lists.
        None if a.f_type.empty().ty() != super::Ty::Void => write_data(2, &[], out),
        None => out.push(0),
    }
}

fn write_data(tag: u8, d: &[u8], out: &mut KeyBytes) {
    out.push(tag);
    out.extend_from_slice(&(d.len() as u32).to_ne_bytes());
    out.extend_from_slice(d);
}

fn write_val(v: &Val, out: &mut KeyBytes) -> Result<(), &'static str> {
    let ty = v.ty();
    let mut data = |d: &[u8]| write_data(ty as u8, d, out);
    match v {
        Val::Void => data(&[]),
        Val::Int(i) | Val::Pair(i) | Val::Quad(i) | Val::Enum(_, i) => data(&i.to_ne_bytes()),
        Val::Bool(b) => data(&[u8::from(*b)]),
        Val::Ec(e) => data(&e.to_ne_bytes()),
        Val::Lc(l) => [l.asn, l.ldp1, l.ldp2].iter().for_each(|i| data(&i.to_ne_bytes())),
        Val::Rd(r) => data(&r.0.to_ne_bytes()),
        Val::Ip(a) => data(&a.octets()),
        Val::Mac(m) => data(&m.0),
        Val::Net(n) => data(n.to_string().as_bytes()),
        Val::String(s) => data(s.as_bytes()),
        Val::Bytestring(d) | Val::Path(d) | Val::Clist(d) | Val::Eclist(d) | Val::Lclist(d) => data(d),
        Val::PathMask(_)
        | Val::PathMaskItem(_)
        | Val::Set(_)
        | Val::PrefixSet(_)
        | Val::Route(_)
        | Val::RoutesBlock(_) => return Err(ty.name()),
    }
    Ok(())
}

/// Give the merged route `to` attributes which are the same in all routes of a
/// group, taken from its newest member. The iterator runs from oldest to newest.
/// Read-only attributes and expressions are left out.
///
/// The next hop is copied at once, so the result does not depend on the order of
/// keys. The attribute `gw` implies its interface.
pub fn copy_common<'a>(
    keys: &[RouteKey],
    mut members: impl DoubleEndedIterator<Item = &'a Rte>,
    to: &mut Rta,
) {
    let from = &members.next_back().expect("the group is not empty").attrs;
    let statics = || {
        keys.iter().filter_map(|k| match k.0 {
            Kind::Static(a) => Some(a),
            _ => None,
        })
    };
    let has = |list: &[StaticAttr]| statics().any(|a| list.contains(&a));
    for k in keys {
        match &k.0 {
            Kind::Dynamic(a) => a.copy(from, to),
            Kind::Static(StaticAttr::From) => to.from = from.from,
            Kind::Static(StaticAttr::Scope) => to.scope = from.scope,
            Kind::Static(StaticAttr::Dest) => to.dest = from.dest,
            Kind::Static(StaticAttr::Preference) => to.pref = from.pref,
            _ => {}
        }
    }

    if has(&[StaticAttr::Dest, StaticAttr::Gw, StaticAttr::Ifname]) {
        to.resolution_failed = from.resolution_failed;
    }
    let via = has(&[StaticAttr::Gw, StaticAttr::Ifname]);
    if via {
        // Keep failed lookups too. They must yield to an independent way on recovery.
        to.hostentry = resolution_source(from, members, has(&[StaticAttr::Gw])).hostentry.clone();
    }
    let Some(old) = from.nexthop().filter(|_| from.dest == Rtd::Unicast) else { return };
    let mut nh = Nexthop::default();
    if via {
        to.dest = Rtd::Unicast;
        nh.iface = old.iface.clone();
    }
    if has(&[StaticAttr::Gw]) {
        nh.gw = old.gw;
    }
    if has(&[StaticAttr::Gw, StaticAttr::Onlink]) {
        nh.onlink = old.onlink;
    }
    if has(&[StaticAttr::Weight]) {
        nh.weight = old.weight;
    }
    if has(&[StaticAttr::GwMpls, StaticAttr::GwMplsStack]) {
        nh.labels = old.labels.clone();
    }
    if nh != Nexthop::default() {
        to.nh = [nh].into();
    }
}

/// The newest member can itself resolve through this group. Prefer a shorter
/// way to the same next hop if possible. Never invent an independent exit.
fn resolution_source<'a>(
    mut from: &'a Rta,
    members: impl Iterator<Item = &'a Rte>,
    gateway: bool,
) -> &'a Rta {
    let (Some(he), Some(old)) = (&from.hostentry, from.nexthop()) else { return from };
    let mut best = he.anchor_depth().unwrap_or(usize::MAX);
    for r in members {
        let a = &r.attrs;
        let Some(n) = a.nexthop().filter(|_| a.is_reachable() && !a.resolution_failed) else { continue };
        // The gateway key implies its interface and onlink without comparing them.
        if !crate::iface::same_iface(n.iface.as_ref(), old.iface.as_ref())
            || gateway && n.onlink != old.onlink
        {
            continue;
        }
        let Some(he) = &a.hostentry else { return a };
        if let Some(depth) = he.anchor_depth().filter(|d| *d < best) {
            best = depth;
            from = a;
        }
    }
    from
}

impl DynAttr {
    fn copy(&self, from: &Rta, to: &mut Rta) {
        let Some(e) = from.eattrs.find(self.code) else { return };
        let mut e = e.clone();
        if self.ty == EaType::Bitfield {
            // Other flags may be different.
            let others = to.eattrs.get_int(self.code, 0);
            e.val = (others | e.val.int() & self.bit_mask()).into();
        }
        to.eattrs.set(e);
    }
}
