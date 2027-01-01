//! Next hops used by the calculation.

use crate::iface::IfaceId;
use crate::*;
use bird_core::lib::list::SharedList;

/// Next hop with the OSPF interface it goes through.
#[derive(Clone, Debug)]
pub struct Hop {
    pub nh: Nexthop,
    pub ifa: IfaceId,
}
impl Hop {
    /// The destination is directly on the interface.
    fn is_device(&self) -> bool {
        self.nh.gw.is_zero()
    }
}

/// Sorted next hops, shared by routes through the same routers.
pub type Hops = SharedList<Hop>;

/// Path to a node or a network.
#[derive(Clone, Debug, Default)]
pub enum Via {
    /// Unknown path; that to a configured stub network.
    #[default]
    Nowhere,
    /// Path through a virtual link. It has to be replaced by the real one according
    /// to summary LSAs in the transit area.
    Vlink,
    /// Path over a neighbor which is not back yet after our restart. Others still count on it, so packets
    /// must not take another one.
    Missing,
    /// None, and packets must not follow a less specific route, see `activate_area_nets`.
    Discard,
    Hops(Hops),
}

impl Via {
    pub fn is_vlink(&self) -> bool {
        matches!(self, Via::Vlink)
    }
    /// Is there a path whose next hops are not known? Others of the same cost are preferred.
    pub fn is_dummy(&self) -> bool {
        matches!(self, Via::Vlink | Via::Missing)
    }
    pub fn hops(&self) -> &[Hop] {
        match self {
            Via::Hops(h) => h,
            _ => &[],
        }
    }
    pub fn one(hop: Hop) -> Via {
        Via::Hops([hop].into())
    }
    /// Sort next hops, remove duplicates and those over the limit. `None` for an
    /// empty list.
    pub fn from_list(mut list: Vec<Hop>, limit: usize) -> Option<Via> {
        list.sort_by(|a, b| nexthop_cmp(&a.nh, &b.nh));
        list.dedup_by(|a, b| nexthop_cmp(&a.nh, &b.nh).is_eq());
        list.truncate(limit);
        (!list.is_empty()).then(|| Via::Hops(list.into()))
    }
    /// Are both the same object?
    pub fn is_same(&self, other: &Via) -> bool {
        match (self, other) {
            (Via::Hops(a), Via::Hops(b)) => a.ptr_eq(b),
            (Via::Vlink, Via::Vlink) | (Via::Nowhere, Via::Nowhere) | (Via::Discard, Via::Discard) => true,
            (Via::Missing, Via::Missing) => true,
            _ => false,
        }
    }
    /// Add next hops of another path of the same cost.
    pub fn merge(&mut self, other: &Via, limit: usize) {
        if self.is_same(other) {
            return;
        }
        let list = self.hops().iter().chain(other.hops()).cloned().collect();
        if let Some(via) = Via::from_list(list, limit) {
            *self = via;
        }
    }
    /// Replace every next hop directly on an interface by those from the function
    /// and keep others. `None` when nothing remains.
    pub fn resolve_devices(&self, limit: usize, resolve: impl Fn(&Hop) -> Vec<Hop>) -> Option<Via> {
        if !self.hops().iter().any(Hop::is_device) {
            return Some(self.clone());
        }
        let resolved = |h: &Hop| if h.is_device() { resolve(h) } else { vec![h.clone()] };
        Via::from_list(self.hops().iter().flat_map(resolved).collect(), limit)
    }
    /// Equal next hops, whether they are shared or not.
    pub fn equal(&self, other: &Via) -> bool {
        let (a, b) = (self.hops(), other.hops());
        let is_equal = || a.len() == b.len() && a.iter().zip(b).all(|(a, b)| a.nh.equal(&b.nh));
        self.is_same(other) || !a.is_empty() && is_equal()
    }
}

/// The same interface and weight with a gateway.
pub fn with_gateway(hop: &Hop, gw: IpAddr) -> Hop {
    Hop { nh: Nexthop { gw, ..hop.nh.clone() }, ifa: hop.ifa }
}
