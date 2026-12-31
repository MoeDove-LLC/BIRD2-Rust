//! Discovery of other routers. A received advertisement creates a route in the
//! table of neighbors, which exists as long as the lifetime of the router.

use crate::iface::IfaceId;
use crate::{Radv, EA_LIFETIME};
use bird_core::prelude::*;

/// Limit for one interface; others are ignored, as they may be forged.
const MAX_ROUTERS: usize = 256;

pub struct Router {
    iface: Rc<Iface>,
    /// As advertised, in seconds.
    lifetime: u16,
    expires: Btime,
}

impl Radv {
    /// `radv_receive_ra`
    pub(crate) fn receive_ra(&mut self, core: &mut Core, id: IfaceId, from: IpAddr, lifetime: u16) {
        let i = &self.ifaces[id];
        let iface = i.iface.clone();
        trace!(core, self.id, D_PACKETS, "Received RA from {from} via {}", iface.name);
        if !i.cf.router_discovery {
            return;
        }
        let n = NetAddr::Neighbor { addr: from, ifindex: iface.index.get() };
        if lifetime == 0 {
            trace!(core, self.id, D_EVENTS, "Router {n} withdrawn");
            self.forget_router(core, &n);
            return;
        }
        trace!(core, self.id, D_EVENTS, "Router {n} advertised on {} (lifetime {lifetime} s)", iface.name);
        let count = self.routers.values().filter(|r| Rc::ptr_eq(&r.iface, &iface)).count();
        if count >= MAX_ROUTERS && !self.routers.contains_key(&n) {
            return self.log_packet(core, format_args!("Too many routers on {}, {from} ignored", iface.name));
        }
        let expires = core.now() + Btime::secs(lifetime.into());
        self.routers.insert(n.clone(), Router { iface, lifetime, expires });
        core.timer_set_min(self.routers_timer, expires);
        self.announce_router(core, &n);
    }
    /// `radv_announce_nbr`
    fn announce_router(&self, core: &mut Core, n: &NetAddr) {
        let (Some(ch), Some(r)) = (self.neighbor_channel, self.routers.get(n)) else { return };
        let Some(src) = core.protos[self.id].main_source.clone() else { return };
        let mut a = Rta::new(Rts::Radv, Scope::Universe, Rtd::None);
        a.pref = core.channels[ch].preference;
        a.eattrs.set_int(EA_LIFETIME, 0, EaType::Int, r.lifetime.into());
        core.rte_update(ch, n, Some(Rte::new(a, &src)), &src);
    }
    pub(crate) fn announce_routers(&self, core: &mut Core) {
        let Some(ch) = self.neighbor_channel else { return };
        let routers = self.routers.keys();
        if core.recheck_imports_first(ch, []) {
            let mut nets: Vec<_> = routers.collect();
            core.order_imports(ch, &mut nets, |n| Some((*n, 0)));
            nets.into_iter().for_each(|n| self.announce_router(core, n));
        } else {
            routers.for_each(|n| self.announce_router(core, n));
        }
    }
    /// `radv_withdraw_nbr`
    fn forget_router(&mut self, core: &mut Core, n: &NetAddr) {
        if self.routers.remove(n).is_none() {
            return;
        }
        if let (Some(ch), Some(src)) = (self.neighbor_channel, core.protos[self.id].main_source.clone()) {
            core.rte_update(ch, n, None, &src);
        }
    }
    /// Forget all routers of an interface, as nothing is heard there any more.
    pub(crate) fn withdraw_routers(&mut self, core: &mut Core, i: &Rc<Iface>) {
        let on_iface = self.routers.iter().filter(|(_, r)| Rc::ptr_eq(&r.iface, i));
        let list: Vec<_> = on_iface.map(|(n, _)| n.clone()).collect();
        for n in list {
            trace!(core, self.id, D_EVENTS, "Router {n} withdrawn");
            self.forget_router(core, &n);
        }
    }
    /// `radv_prune_neighbors`
    pub(crate) fn expire_routers(&mut self, core: &mut Core) {
        trace!(core, self.id, D_EVENTS, "Neighbor prune timer fired");
        let now = core.now();
        let expired: Vec<_> =
            self.routers.iter().filter(|(_, r)| r.expires <= now).map(|(n, _)| n.clone()).collect();
        for n in expired {
            trace!(core, self.id, D_EVENTS, "Router {n} expired");
            self.forget_router(core, &n);
        }
        if let Some(next) = self.routers.values().map(|r| r.expires).min() {
            core.timer_set(self.routers_timer, next);
        }
    }
}
