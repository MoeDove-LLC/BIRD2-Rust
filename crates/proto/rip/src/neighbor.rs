//! Neighbors: routers from which a valid packet was received.

use crate::iface::IfaceId;
use crate::Rip;
use bird_core::arena::Id;
use bird_core::bfd::{BfdOptions, BfdRequest, BfdRequestId, BfdStatus};
use bird_core::log::Level;
use bird_core::prelude::*;
use std::collections::HashMap;

/// Limit for one interface. Others are ignored, as anybody can send packets from any number of
/// link-local addresses and fill the memory. Usual links have less than a hundred.
pub(crate) const MAX_NEIGHBORS: usize = 4096;

pub type NeighborId = Id<RipNeighbor>;

pub struct RipNeighbor {
    pub iface: IfaceId,
    pub addr: IpAddr,
    pub nbr: Rc<Neighbor>,
    /// Number of routes in the table.
    pub routes: u32,
    pub last_seen: Btime,
    pub bfd: Option<BfdRequestId>,
    /// Demand circuits: sequence number of its last update and the time when it came.
    pub last_update: Option<(u16, Btime)>,
    /// Demand circuits: the last number before it was restarted, and the time when that was seen.
    pub previous_update: Option<(u16, Btime)>,
    /// Demand circuits: its whole table was received.
    pub has_sent_table: bool,
    /// Demand circuits: it has not acknowledged some updates, so nobody waits for it until
    /// it acknowledges something.
    pub is_silent: bool,
    /// Demand circuits: it has acknowledged something, and all what followed.
    pub has_acked: bool,
    /// Demand circuits: it has acknowledged something at any time.
    pub is_proven: bool,
    /// Demand circuits: how many times in succession it was given up, and the time when it may
    /// get the whole table again without asking for it.
    pub failures: u32,
    pub table_at: Btime,
    /// Demand circuits: it has to get the whole table, as it missed something.
    pub needs_table: bool,
    /// Demand circuits: time of the first packet since its last answer which it should have
    /// answered.
    pub unanswered_since: Option<Btime>,
}

/// Last received sequence numbers of cryptographic authentication. They outlive neighbors:
/// otherwise, somebody could send old packets of a neighbor which was lost.
#[derive(Default)]
pub struct Sequences(HashMap<(u32, IpAddr, u8), u32>);

impl Sequences {
    /// The number of a neighbor on the interface with the given index and a key.
    pub fn last(&self, ifindex: u32, addr: IpAddr, key: u8) -> u32 {
        self.0.get(&(ifindex, addr, key)).copied().unwrap_or(0)
    }
    pub fn set(&mut self, ifindex: u32, addr: IpAddr, key: u8, seq: u32) {
        self.0.insert((ifindex, addr, key), seq);
    }
    pub fn forget_iface(&mut self, ifindex: u32) {
        self.0.retain(|k, _| k.0 != ifindex);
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
    /// Network of our address near a neighbor, or near a diagnostic program.
    pub(crate) fn subnet_with(&self, ifa: IfaceId, addr: IpAddr) -> Option<NetAddr> {
        let addrs = self.ifaces.get(ifa)?.iface.addrs.borrow();
        let near = addrs.iter().map(|a| &a.prefix).filter(|n| n.contains(addr));
        near.max_by_key(|n| n.pxlen()).cloned()
    }
    /// Existing or new neighbor which has sent a valid packet
    /// (`rip_get_neighbor`).
    pub(crate) fn get_neighbor(&mut self, core: &mut Core, ifa: IfaceId, addr: IpAddr) -> Option<NeighborId> {
        if let Some(n) = self.find_neighbor(ifa, addr) {
            return Some(n);
        }
        let i = self.ifaces.get_mut(ifa)?;
        if i.neighbors.len() >= MAX_NEIGHBORS {
            let name = i.iface.name.clone();
            self.log_packet(core, Level::Remote, format_args!("Too many neighbors on {name}, {addr} ignored"));
            return None;
        }
        let nbr = core.neigh_find(self.id, addr, Some(&i.iface), NeighFlags::empty())?;
        trace!(core, self.id, D_EVENTS, "New neighbor {addr} on {}", i.iface.name);
        let n = self.neighbors.insert(RipNeighbor {
            iface: ifa,
            addr,
            nbr,
            routes: 0,
            last_seen: core.now(),
            bfd: None,
            last_update: None,
            previous_update: None,
            has_sent_table: false,
            is_silent: false,
            has_acked: false,
            is_proven: false,
            failures: 0,
            table_at: Btime::ZERO,
            needs_table: false,
            unanswered_since: None,
        });
        i.neighbors.push(n);
        i.lost.retain(|a| *a != addr);
        Some(n)
    }
    /// Its routes are recognized by the missing neighbor and removed by the main
    /// timer (`rip_remove_neighbor`).
    pub(crate) fn remove_neighbor(&mut self, core: &mut Core, id: NeighborId) {
        let Some(n) = self.neighbors.remove(id) else { return };
        self.has_lost_neighbor = true;
        core.neigh_release(&n.nbr);
        let Some(ifa) = self.ifaces.get_mut(n.iface) else { return };
        trace!(core, self.id, D_EVENTS, "Removing neighbor {} on {}", n.addr, ifa.iface.name);
        ifa.neighbors.retain(|x| *x != id);
        ifa.stop_waiting_for(id);
        if let Some(b) = n.bfd {
            core.bfd_release(b);
        }
        // On a demand circuit, it would not send its routes again by itself.
        self.await_tables(core, n.iface);
        self.kick_timer(core);
    }
    /// The neighbor does not answer. On a demand circuit, it is asked for its table until it
    /// does (RFC 2091, section 6.3), as nobody would say anything there before the next change of
    /// a route. Addresses which have neither sent routes nor acknowledged ours are not worth it.
    fn lose_neighbor(&mut self, core: &mut Core, id: NeighborId) {
        let Some(n) = self.neighbors.get(id) else { return };
        if let Some(i) = self.ifaces.get_mut(n.iface).filter(|i| i.cf.demand_circuit) {
            if n.is_proven || n.routes > 0 || n.bfd.is_some() {
                i.lost.insert(0, n.addr);
                i.lost.truncate(MAX_NEIGHBORS);
            }
        }
        self.remove_neighbor(core, id);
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
    /// periodic updates, so they stay, unless they have not answered for the same time
    /// (RFC 2091, section 6.3), or have neither sent any route nor acknowledged ours.
    pub(crate) fn expire_neighbors(&mut self, core: &mut Core, now: Btime) -> Btime {
        let mut next = Btime::INFINITY;
        for id in self.iface_order.clone() {
            let Some(ifa) = self.ifaces.get(id) else { continue };
            let (timeout, is_demand) = (ifa.cf.timeout_time, ifa.cf.demand_circuit);
            for n in ifa.neighbors.clone() {
                let r = &self.neighbors[n];
                if is_demand && r.unanswered_since.is_none() && (r.has_acked || r.routes > 0) {
                    continue;
                }
                let expires = r.unanswered_since.unwrap_or(r.last_seen) + timeout;
                if expires <= now {
                    if r.unanswered_since.is_some() {
                        let name = &self.ifaces[id].iface.name;
                        trace!(core, self.id, D_EVENTS, "Neighbor {} on {name} does not answer", r.addr);
                    }
                    self.lose_neighbor(core, n);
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
    pub(crate) fn bfd_notify(&mut self, core: &mut Core, id: NeighborId, status: BfdStatus) {
        let Some(n) = self.neighbors.get(id).filter(|_| status.down) else { return };
        if let Some(i) = self.ifaces.get(n.iface) {
            trace!(core, self.id, D_EVENTS, "BFD session down for nbr {} on {}", n.addr, i.iface.name);
        }
        self.lose_neighbor(core, id);
    }
}
