//! Neighbors: routers from which a valid packet was received.

use crate::iface::IfaceId;
use crate::Rip;
use bird_core::arena::Id;
use bird_core::bfd::{BfdOptions, BfdRequest, BfdRequestId, BfdStatus};
use bird_core::prelude::*;

pub type NeighborId = Id<RipNeighbor>;

pub struct RipNeighbor {
    pub iface: IfaceId,
    pub addr: IpAddr,
    pub nbr: Rc<Neighbor>,
    /// Number of routes in the table.
    pub routes: u32,
    pub last_seen: Btime,
    pub bfd: Option<BfdRequestId>,
    /// Last received sequence number of cryptographic authentication for each key.
    pub sequences: Vec<(u8, u32)>,
    /// Demand circuits: its whole table was received.
    pub has_sent_table: bool,
    /// Demand circuits: it stopped acknowledging updates, so nobody waits for it.
    pub is_silent: bool,
    /// Demand circuits: it has to get the whole table, as it missed something.
    pub needs_table: bool,
}

impl RipNeighbor {
    pub fn sequence(&self, key: u8) -> u32 {
        self.sequences.iter().find(|(k, _)| *k == key).map_or(0, |(_, seq)| *seq)
    }
    pub fn set_sequence(&mut self, key: u8, seq: u32) {
        match self.sequences.iter_mut().find(|(k, _)| *k == key) {
            Some((_, old)) => *old = seq,
            None => self.sequences.push((key, seq)),
        }
    }
}

impl Rip {
    pub(crate) fn find_neighbor(&self, ifa: IfaceId, addr: IpAddr) -> Option<NeighborId> {
        let list = &self.ifaces.get(ifa)?.neighbors;
        list.iter().copied().find(|n| self.neighbors.get(*n).is_some_and(|n| n.addr == addr))
    }
    /// Can a router with the address be a neighbor?
    pub(crate) fn is_on_link(&self, core: &Core, ifa: IfaceId, addr: IpAddr) -> bool {
        let Some(i) = self.ifaces.get(ifa) else { return false };
        i.is_link_up()
            && core
                .neigh_lookup(self.id, addr, Some(&i.iface), NeighFlags::empty())
                .is_some_and(|(scope, _)| scope > Scope::Host)
    }
    /// Existing or new neighbor which has sent a valid packet
    /// (`rip_get_neighbor`).
    pub(crate) fn get_neighbor(&mut self, core: &mut Core, ifa: IfaceId, addr: IpAddr) -> Option<NeighborId> {
        if let Some(n) = self.find_neighbor(ifa, addr) {
            return Some(n);
        }
        let i = self.ifaces.get_mut(ifa)?;
        let nbr = core.neigh_find(self.id, addr, Some(&i.iface), NeighFlags::empty())?;
        trace!(core, self.id, D_EVENTS, "New neighbor {addr} on {}", i.iface.name);
        let n = self.neighbors.insert(RipNeighbor {
            iface: ifa,
            addr,
            nbr,
            routes: 0,
            last_seen: core.now(),
            bfd: None,
            sequences: vec![],
            has_sent_table: false,
            is_silent: false,
            needs_table: false,
        });
        i.neighbors.push(n);
        Some(n)
    }
    /// Its routes are recognized by the missing neighbor and removed by the main
    /// timer (`rip_remove_neighbor`).
    pub(crate) fn remove_neighbor(&mut self, core: &mut Core, id: NeighborId) {
        let Some(n) = self.neighbors.remove(id) else { return };
        self.has_lost_neighbor = true;
        let Some(ifa) = self.ifaces.get_mut(n.iface) else { return };
        trace!(core, self.id, D_EVENTS, "Removing neighbor {} on {}", n.addr, ifa.iface.name);
        ifa.neighbors.retain(|x| *x != id);
        ifa.stop_waiting_for(id);
        if let Some(b) = n.bfd {
            core.bfd_release(b);
        }
        self.kick_timer(core);
    }
    /// `rip_neigh_notify`
    pub(crate) fn neighbor_notify(&mut self, core: &mut Core, n: &Rc<Neighbor>) {
        let Some((id, r)) = self.neighbors.iter().find(|(_, r)| Rc::ptr_eq(&r.nbr, n)) else { return };
        // The state of the link known to the interface may be older.
        let is_link_up = self.ifaces.get(r.iface).is_some_and(|i| i.is_link_up());
        if n.scope.get().is_none_or(|s| s <= Scope::Host) || !is_link_up {
            self.remove_neighbor(core, id);
        }
    }

    /// Remove neighbors from which nothing was received for a long time. Returns
    /// the time of the next check. Neighbors on demand circuits do not send
    /// periodic updates, so they stay.
    pub(crate) fn expire_neighbors(&mut self, core: &mut Core, now: Btime) -> Btime {
        let mut next = Btime::INFINITY;
        for id in self.iface_order.clone() {
            let Some(ifa) = self.ifaces.get(id).filter(|i| !i.cf.demand_circuit) else { continue };
            let timeout = ifa.cf.timeout_time;
            for n in ifa.neighbors.clone() {
                let expires = self.neighbors[n].last_seen + timeout;
                if expires <= now {
                    self.remove_neighbor(core, n);
                } else {
                    next = next.min(expires);
                }
            }
        }
        next
    }

    /// Create or cancel the BFD session according to the configuration
    /// (`rip_update_bfd`).
    pub(crate) fn update_bfd(&mut self, core: &mut Core, id: NeighborId) {
        let ng = self.is_ng();
        let Some(n) = self.neighbors.get_mut(id) else { return };
        let Some(ifa) = self.ifaces.get(n.iface) else { return };
        match n.bfd {
            None if ifa.cf.bfd => {
                // RIPv2 uses the address of the socket. For RIPng, take the address
                // from the prefix of the neighbor, which is link-local too.
                let local =
                    if ng { n.nbr.ifa.borrow().as_ref().map_or(IpAddr::NONE, |a| a.ip) } else { ifa.local };
                let pid = self.id;
                n.bfd = Some(core.bfd_request(BfdRequest {
                    owner: Owner::Proto(pid),
                    addr: n.addr,
                    local,
                    iface: n.nbr.iface(),
                    vrf: core.protos[pid].vrf.clone(),
                    opts: BfdOptions::default(),
                    status: BfdStatus::default(),
                    session: None,
                    hook: Rc::new(move |core, status| {
                        core.with_proto(pid, |p: &mut Rip, core| p.bfd_notify(core, id, status));
                    }),
                }));
            }
            Some(b) if !ifa.cf.bfd => {
                core.bfd_release(b);
                n.bfd = None;
            }
            _ => {}
        }
    }
    /// `rip_bfd_notify`
    fn bfd_notify(&mut self, core: &mut Core, id: NeighborId, status: BfdStatus) {
        let Some(n) = self.neighbors.get(id).filter(|_| status.down) else { return };
        if let Some(i) = self.ifaces.get(n.iface) {
            trace!(core, self.id, D_EVENTS, "BFD session down for nbr {} on {}", n.addr, i.iface.name);
        }
        self.remove_neighbor(core, id);
    }
}
