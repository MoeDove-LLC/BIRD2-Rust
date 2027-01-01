//! What a path protocol has to know of this router: its addresses, and links to others.

use crate::iface::{IfFlags, Iface};
use crate::proto::ProtoId;
use crate::Core;
use bird_lib::{Ip4, Scope};
use std::collections::BTreeSet;
use std::rc::Rc;

/// IPv4 addresses of this router outside of VRFs, on interfaces which are up.
#[derive(Default)]
pub struct OwnAddresses {
    /// Neighbors may have them as next hops.
    pub all: BTreeSet<Ip4>,
    /// Those of loopbacks, which are the usual ends of paths.
    pub loopback: BTreeSet<Ip4>,
}

/// Labels are common to the whole router, so customers in VRFs have nothing to do with them.
pub fn is_in_vrf(i: &Iface) -> bool {
    i.has(IfFlags::VRF) || i.master.borrow().as_ref().is_some_and(|m| m.has(IfFlags::VRF))
}
fn addresses(i: &Iface) -> Vec<Ip4> {
    let addrs = i.addrs.borrow();
    addrs.iter().filter(|a| a.ip.is_ip4() && a.scope > Scope::Host).map(|a| a.ip.to_ip4()).collect()
}

impl OwnAddresses {
    pub fn find(core: &Core) -> OwnAddresses {
        let mut own = OwnAddresses::default();
        for i in core.ifaces.list.iter().filter(|i| i.is_up() && !is_in_vrf(i)) {
            let list = addresses(i);
            if i.has(IfFlags::LOOPBACK) {
                own.loopback.extend(&list);
            }
            own.all.extend(list);
        }
        own
    }
}

impl Core {
    /// Packets for this router go there when their label is taken off.
    pub fn path_loopback(&self) -> Option<&Rc<Iface>> {
        self.ifaces.list.iter().find(|i| i.is_up() && i.has(IfFlags::LOOPBACK) && !is_in_vrf(i))
    }
    /// Neighbors on these links send packets with labels to a protocol. Nobody else may do that: who can, gets to any
    /// VPN (RFC 8402 8.1). To be repeated when interfaces or options have changed.
    ///
    /// A link which is down for a moment remains, as its neighbors keep our labels: as long as `is_ours` says that the
    /// options have it. With explicit null, neighbors send packets for this router with this label. Linux takes it off
    /// and looks at the next one as if the packet had come from the loopback, so labels have to be accepted there, too.
    pub fn path_use_ifaces<'a>(
        &mut self,
        pid: ProtoId,
        links: impl IntoIterator<Item = &'a Rc<Iface>>,
        is_ours: impl Fn(&Iface) -> bool,
        has_explicit_null: bool,
    ) {
        let is_kept = |i: &Iface| if i.has(IfFlags::LOOPBACK) { has_explicit_null } else { is_ours(i) };
        let used = self.mpls_used_ifaces().filter(|(_, users)| users.contains(&pid));
        let others: Vec<_> = used.map(|(i, _)| i.clone()).filter(|i| !is_kept(i)).collect();
        others.iter().for_each(|i| self.mpls_use_iface(pid, i, false));
        links.into_iter().for_each(|i| self.mpls_use_iface(pid, i, true));
        if let Some(lo) = self.path_loopback().filter(|_| has_explicit_null).cloned() {
            self.mpls_use_iface(pid, &lo, true);
        }
    }
    /// Does an interface outside of VRFs have the address, whatever its state is? Protocols need one which
    /// stays the same when a link fails.
    pub fn has_stable_address(&self, a: Ip4) -> bool {
        let has = |i: &Rc<Iface>| !i.has(IfFlags::SHUTDOWN) && !is_in_vrf(i) && addresses(i).contains(&a);
        self.ifaces.list.iter().any(has)
    }
    /// Why a protocol cannot begin yet which needs labels and this address, for its status.
    pub fn path_obstacle(&self, a: Ip4) -> Option<String> {
        let of_address = || (!self.has_stable_address(a)).then(|| format!("Waiting for address {a}"));
        self.mpls_obstacle(0).or_else(of_address)
    }
    /// Links to other routers which work now, with our address on them.
    pub fn path_links(&self) -> impl Iterator<Item = (&Rc<Iface>, Ip4)> {
        let is_usable = |i: &Iface| {
            i.has(IfFlags::UP | IfFlags::LINK_UP)
                && !i.has(IfFlags::LOOPBACK)
                && !i.has(IfFlags::IGNORE)
                && !is_in_vrf(i)
        };
        let address = |i: &Iface| Some(i.addr4.borrow().as_ref()?.ip.to_ip4());
        self.ifaces.list.iter().filter_map(move |i| Some((i, address(i).filter(|_| is_usable(i))?)))
    }
}
