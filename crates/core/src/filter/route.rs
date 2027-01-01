//! Access to attributes of routes from filters.

use super::value::emptied;
use super::{DynAttr, Ty, Val};
use crate::attrs::{Adata, EaType, EaVal, Eattr, Nexthop, Rta, Rtd};
use crate::neighbor::NeighFlags;
use crate::sets;
use crate::table::{MissingHop, Rte, RteFlags};
use crate::Core;
use bird_lib::ip::MPLS_NULL;
use bird_lib::{IpAddr, MacAddr, NetAddr, Scope};

/// Attribute which every route has (`struct f_static_attr`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum StaticAttr {
    From,
    Gw,
    Net,
    Proto,
    Source,
    Scope,
    Dest,
    Ifname,
    Ifindex,
    Weight,
    Preference,
    GwMpls,
    GwMplsStack,
    Onlink,
}

const STATIC_ATTRS: [StaticAttr; 14] = [
    StaticAttr::From,
    StaticAttr::Gw,
    StaticAttr::Net,
    StaticAttr::Proto,
    StaticAttr::Source,
    StaticAttr::Scope,
    StaticAttr::Dest,
    StaticAttr::Ifname,
    StaticAttr::Ifindex,
    StaticAttr::Weight,
    StaticAttr::Preference,
    StaticAttr::GwMpls,
    StaticAttr::GwMplsStack,
    StaticAttr::Onlink,
];

const MPLS_MAX_LABEL: u32 = 0xf_ffff;

impl StaticAttr {
    pub(super) fn all() -> impl Iterator<Item = StaticAttr> {
        STATIC_ATTRS.into_iter()
    }
    pub fn name(self) -> &'static str {
        match self {
            StaticAttr::From => "from",
            StaticAttr::Gw => "gw",
            StaticAttr::Net => "net",
            StaticAttr::Proto => "proto",
            StaticAttr::Source => "source",
            StaticAttr::Scope => "scope",
            StaticAttr::Dest => "dest",
            StaticAttr::Ifname => "ifname",
            StaticAttr::Ifindex => "ifindex",
            StaticAttr::Weight => "weight",
            StaticAttr::Preference => "preference",
            StaticAttr::GwMpls => "gw_mpls",
            StaticAttr::GwMplsStack => "gw_mpls_stack",
            StaticAttr::Onlink => "onlink",
        }
    }
    pub fn ty(self) -> Ty {
        match self {
            StaticAttr::From | StaticAttr::Gw => Ty::Ip,
            StaticAttr::Net => Ty::Net,
            StaticAttr::Proto | StaticAttr::Ifname => Ty::String,
            StaticAttr::Source => Ty::EnumRts,
            StaticAttr::Scope => Ty::EnumScope,
            StaticAttr::Dest => Ty::EnumRtd,
            StaticAttr::Ifindex | StaticAttr::Weight | StaticAttr::Preference | StaticAttr::GwMpls => Ty::Int,
            StaticAttr::GwMplsStack => Ty::Clist,
            StaticAttr::Onlink => Ty::Bool,
        }
    }
    pub fn readonly(self) -> bool {
        matches!(self, StaticAttr::Net | StaticAttr::Proto | StaticAttr::Source | StaticAttr::Ifindex)
    }

    /// `FI_RTA_GET`
    pub fn get(self, n: &NetAddr, r: &Rte) -> Val {
        let a = &r.attrs;
        let nh = a.nexthop();
        let iface = || nh.and_then(|n| n.iface.as_ref());
        match self {
            StaticAttr::From => Val::Ip(a.from),
            StaticAttr::Gw => Val::Ip(nh.map_or(IpAddr::NONE, |n| n.gw)),
            StaticAttr::Net => Val::Net(n.clone()),
            StaticAttr::Proto => Val::String(r.src.proto_name.borrow().clone()),
            StaticAttr::Source => Val::Enum(Ty::EnumRts, a.source as u32),
            StaticAttr::Scope => Val::Enum(Ty::EnumScope, a.scope as u32),
            StaticAttr::Dest => Val::Enum(Ty::EnumRtd, a.dest as u32),
            StaticAttr::Ifname => Val::String(iface().map_or("".into(), |i| (*i.name).into())),
            StaticAttr::Ifindex => Val::Int(iface().map_or(0, |i| i.index.get())),
            StaticAttr::Weight => Val::Int(nh.map_or(0, |n| u32::from(n.weight)) + 1),
            StaticAttr::Preference => Val::Int(a.pref.into()),
            StaticAttr::GwMpls => Val::Int(nh.and_then(|n| n.labels.first().copied()).unwrap_or(MPLS_NULL)),
            StaticAttr::GwMplsStack => {
                // Even an empty stack is defined.
                let labels = nh.filter(|n| !n.labels.is_empty());
                Val::Clist(labels.map_or_else(emptied, |n| sets::from_iter(n.labels.iter().copied())))
            }
            StaticAttr::Onlink => Val::Bool(nh.is_some_and(|n| n.onlink)),
        }
    }

    /// Why no route can have the value. The type has been checked.
    pub(super) fn check_value(self, v: &Val) -> Result<(), String> {
        match (self, v) {
            (StaticAttr::Dest, Val::Enum(_, d)) if special_dest(*d).is_none() => {
                Err("Destination can be changed only to blackhole, unreachable or prohibit".into())
            }
            (StaticAttr::GwMpls, Val::Int(label)) if *label > MPLS_MAX_LABEL => Err("Invalid MPLS label".into()),
            (StaticAttr::Weight, Val::Int(w)) if !(1..=256).contains(w) => {
                Err("Setting weight value out of bounds".into())
            }
            (StaticAttr::Preference, Val::Int(p)) if u16::try_from(*p).is_err() => {
                Err("Setting preference value out of bounds".into())
            }
            _ => Ok(()),
        }
    }

    /// `FI_RTA_SET`; the type of the value has been checked.
    pub fn set(self, core: &Core, r: &mut Rte, v: Val) -> Result<(), String> {
        self.check_value(&v)?;
        let proto = r.src.proto;
        let a = r.attrs_mut();
        match (self, v) {
            (StaticAttr::From, Val::Ip(ip)) => {
                if a.from != ip {
                    a.preserve_flow_originator();
                    a.from = ip;
                }
            }
            (StaticAttr::Gw, Val::Ip(gw)) => {
                let old = a.nh.first();
                let onlink = old.is_some_and(|n| n.onlink);
                let iface = old.and_then(|n| n.iface.clone()).filter(|_| onlink || gw.is_link_local());
                let flags = if onlink { NeighFlags::ONLINK } else { NeighFlags::empty() };
                let iface = match core.neigh_lookup(proto, gw, iface.as_ref(), flags) {
                    Some((scope, iface)) if scope != Scope::Host => iface,
                    _ => {
                        if Core::valid_neighbor(gw, iface.as_ref(), flags) {
                            core.missing_hop(MissingHop::Gateway(gw, iface, flags));
                        }
                        return Err("Invalid gw address".into());
                    }
                };
                let keep = old.map_or((0, 0), |n| (n.weight, n.labels_orig));
                a.nh = [Nexthop {
                    gw,
                    iface,
                    onlink,
                    weight: keep.0,
                    labels_orig: keep.1,
                    implicit_null: false,
                    labels: Default::default()
                }].into();
                a.dest = Rtd::Unicast;
                a.clear_resolution();
                r.flags |= RteFlags::WATCHED;
            }
            (StaticAttr::Scope, Val::Enum(_, s)) => a.scope = Scope::from_u8(s as u8),
            (StaticAttr::Dest, Val::Enum(_, d)) => {
                a.dest = special_dest(d).unwrap_or(a.dest);
                // Used again if the filter sets another next hop
                let keep = a.nh.first().filter(|n| n.onlink || n.weight != 0);
                let keep = keep.map(|n| Nexthop { onlink: n.onlink, weight: n.weight, ..Nexthop::default() });
                a.nh.clear();
                a.nh.extend(keep);
                a.clear_resolution();
                r.flags -= RteFlags::WATCHED;
            }
            (StaticAttr::Ifname, Val::String(name)) => {
                let Some(iface) = core.if_find_by_name(&name) else {
                    core.missing_hop(MissingHop::Interface(name));
                    return Err("Invalid iface name".into());
                };
                let keep = a.nh.first().map_or((false, 0, 0), |n| (n.onlink, n.weight, n.labels_orig));
                a.nh = [Nexthop {
                    gw: IpAddr::NONE,
                    iface: Some(iface),
                    onlink: keep.0,
                    weight: keep.1,
                    labels_orig: keep.2,
                    implicit_null: false,
                    labels: Default::default()
                }].into();
                a.dest = Rtd::Unicast;
                a.clear_resolution();
                r.flags |= RteFlags::WATCHED;
            }
            (StaticAttr::GwMpls, Val::Int(label)) => {
                set_labels(a, (label != MPLS_NULL).then_some(label).into_iter());
            }
            (StaticAttr::GwMplsStack, Val::Clist(l)) => {
                let labels = sets::iter::<u32>(&l);
                if labels.len() > bird_lib::MAX_LABEL_STACK {
                    return Err(format!("Too many MPLS labels in stack ({})", labels.len()));
                }
                // The rest after an implicit NULL is ignored
                let labels = labels.take_while(|l| *l != MPLS_NULL);
                let labels: smallvec::SmallVec<[u32; 4]> = labels.collect();
                if let Some(l) = labels.iter().find(|l| **l > MPLS_MAX_LABEL) {
                    return Err(format!("Invalid MPLS label ({l})"));
                }
                set_labels(a, labels.into_iter());
            }
            (StaticAttr::Weight, Val::Int(w)) => {
                if a.dest != Rtd::Unicast {
                    return Err("Setting weight needs regular nexthop ".into());
                }
                a.nh.iter_mut().for_each(|n| n.weight = (w - 1) as u8);
            }
            (StaticAttr::Preference, Val::Int(p)) => {
                a.pref = p as u16;
            }
            (StaticAttr::Onlink, Val::Bool(on)) => set_onlink(a, on),
            _ => return Err("This static attribute is read-only.".into()),
        }
        Ok(())
    }
}

/// Destination which a filter may choose.
fn special_dest(d: u32) -> Option<Rtd> {
    [Rtd::Blackhole, Rtd::Unreachable, Rtd::Prohibit].into_iter().find(|x| *x as u32 == d)
}

/// The flag may be set before a next hop, for which it will be used then.
fn set_onlink(a: &mut Rta, on: bool) {
    match a.nh.first_mut() {
        Some(n) => n.onlink = on,
        None if on => a.nh.push(Nexthop { onlink: true, ..Nexthop::default() }),
        None => {}
    }
}

fn set_labels(a: &mut Rta, labels: impl Iterator<Item = u32>) {
    let hostentry = a.hostentry.is_some();
    if let Some(n) = a.nh.first_mut() {
        n.implicit_null = false;
        n.labels = labels.collect();
        n.labels_orig = if hostentry { n.labels.len() as u8 } else { 0 };
    }
}

impl Rta {
    /// Preserve validation and propagation facts before the first policy write.
    fn before_write(&mut self, id: crate::attrs::EaCode) {
        self.preserve_flow_attr(id);
        self.eattrs.preserve_propagation(id);
    }
}

impl DynAttr {
    /// `FI_EA_GET`
    pub(super) fn get(&self, r: &Rte) -> Val {
        let Some(e) = r.attrs.eattrs.find(self.code) else { return self.f_type.empty() };
        if let Some(part) = self.part {
            return (part.get)(e.val.data()).unwrap_or_else(|| self.f_type.empty());
        }
        let list = || e.val.adata().filter(|a| !a.is_empty()).cloned().unwrap_or_else(emptied);
        match e.ty {
            EaType::Int => match self.f_type {
                Ty::Bool => Val::Bool(e.val.int() != 0),
                t if t.is_enum() => Val::Enum(t, e.val.int()),
                _ => Val::Int(e.val.int()),
            },
            EaType::RouterId => Val::Quad(e.val.int()),
            EaType::Opaque if self.f_type == Ty::EnumEmpty => Val::Enum(Ty::EnumEmpty, 0),
            EaType::Opaque => Val::Bytestring(list()),
            EaType::IpAddress => Val::Ip(e.val.ip()),
            EaType::MacAddress => e.val.data().try_into().map_or(Val::Void, |m| Val::Mac(MacAddr(m))),
            EaType::AsPath => Val::Path(list()),
            EaType::Bitfield => Val::Bool(e.val.int() & self.bit_mask() != 0),
            EaType::IntSet => Val::Clist(list()),
            EaType::EcSet => Val::Eclist(list()),
            EaType::LcSet => Val::Lclist(list()),
            EaType::String => {
                // Stored with a trailing zero
                let text = e.val.data().split(|b| *b == 0).next().unwrap_or_default();
                Val::String(bird_lib::text::decode(text).into())
            }
            EaType::Iface => Val::Void,
        }
    }

    /// Number of the bit for debugging
    pub(super) fn bit_text(&self) -> String {
        self.bit.map_or(String::new(), |b| format!(" bit {b}"))
    }
    pub(super) fn bit_mask(&self) -> u32 {
        1u32.checked_shl(self.bit.unwrap_or(0).into()).unwrap_or(0)
    }

    /// Replace a list by the result of a function, which is quicker than [`DynAttr::get`] and
    /// [`DynAttr::set`]. Returns `false` when it has to be done by them.
    pub(super) fn change_list<E>(
        &self,
        r: &mut Rte,
        change: impl FnOnce(&Val) -> Result<Val, E>,
    ) -> Result<bool, E> {
        let Some(e) = r.attrs.eattrs.find(self.code).filter(|e| e.ty == self.ty) else { return Ok(false) };
        let Some(old) = e.val.adata().filter(|d| !d.is_empty()) else { return Ok(false) };
        let kind = match self.ty {
            EaType::AsPath => Val::Path,
            EaType::IntSet => Val::Clist,
            EaType::EcSet => Val::Eclist,
            EaType::LcSet => Val::Lclist,
            _ => return Ok(false),
        };
        let new = match change(&kind(old.clone()))? {
            Val::Path(d) | Val::Clist(d) | Val::Eclist(d) | Val::Lclist(d) if !d.is_null() => d,
            _ => return Ok(false),
        };
        // Nearly always when communities are deleted, there were none of them. That the
        // attribute was set matters just for simple values.
        if new.ptr_eq(old) && e.flags == self.flags {
            return Ok(true);
        }
        let a = r.attrs_mut();
        a.before_write(self.code);
        if let Some(e) = a.eattrs.iter_mut().find(|e| e.id == self.code) {
            (e.val, e.flags, e.fresh) = (new.into(), self.flags, true);
        }
        Ok(true)
    }
    /// `FI_EA_SET`; the type of the value has been checked.
    pub(super) fn set(&self, r: &mut Rte, v: Val) {
        let val = match v {
            // Such an attribute has no other value than that it is there.
            Val::Bool(false) if self.ty == EaType::Opaque => return self.unset(r),
            v if self.part.is_some() => {
                let Some(part) = self.part else { return };
                let old = r.attrs.eattrs.get_data(self.code).map_or(&[][..], |d| d);
                EaVal::from(Adata::from((part.set)(old, v)))
            }
            Val::Bool(b) if self.ty == EaType::Bitfield => {
                let old = r.attrs.eattrs.get_int(self.code, 0);
                EaVal::from(if b { old | self.bit_mask() } else { old & !self.bit_mask() })
            }
            Val::Bool(b) => EaVal::from(u32::from(b)),
            Val::Int(i) | Val::Quad(i) | Val::Enum(_, i) => EaVal::from(i),
            Val::Ip(a) => EaVal::from(Adata::from(&a.octets())),
            Val::Mac(m) => EaVal::from(Adata::from(&m.0)),
            Val::String(s) => EaVal::from(Adata::concat([&bird_lib::text::encode(&s), &[0]])),
            Val::Bytestring(d) | Val::Path(d) | Val::Clist(d) | Val::Eclist(d) | Val::Lclist(d) => {
                EaVal::from(d)
            }
            _ => return,
        };
        let (id, flags, ty) = (self.code, self.flags, self.ty);
        let a = r.attrs_mut();
        a.before_write(id);
        a.eattrs.set(Eattr { id, flags, ty, originated: true, fresh: true, undef: false, val });
    }

    /// `FI_EA_UNSET`. Only one flag of a bitfield is cleared, unless it is the
    /// last one.
    pub(super) fn unset(&self, r: &mut Rte) {
        if self.ty == EaType::Bitfield {
            let Some(old) = r.attrs.eattrs.find(self.code).map(|e| e.val.int()) else { return };
            if old & !self.bit_mask() != 0 {
                return self.set(r, Val::Bool(false));
            }
        }
        let a = r.attrs_mut();
        a.before_write(self.code);
        a.eattrs.unset(self.code, true);
    }
}
