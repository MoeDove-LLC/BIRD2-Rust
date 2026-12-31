//! Where networks are, for protocols which follow the routes of an IGP.

use super::OwnAddresses;
use crate::channel::ChannelId;
use crate::table::Rte;
use crate::Core;
use bird_lib::{Ip4, NetAddr};
use std::collections::BTreeSet;

/// Where a network is, see [`Core::path_way`].
pub enum Way<'a> {
    /// On this router. Paths of others to it end here.
    Local,
    Via(&'a Rte),
}

impl Core {
    /// The way to a network by the best route exported to a channel which follows an IGP. `None` when there is
    /// no route which could be used.
    pub fn path_way(&self, igp: ChannelId, own: &OwnAddresses, n: &NetAddr) -> Option<Way<'_>> {
        let host = (n.pxlen() == n.prefix().max_pxlen()).then(|| n.prefix().to_ip4());
        if host.is_some_and(|a| own.loopback.contains(&a)) {
            return Some(Way::Local);
        }
        let r = self.rt_best_exported(igp, n).filter(|r| r.attrs.is_reachable())?;
        // Behind a next hop without an address there is no other router.
        let is_direct = r.attrs.nh.iter().any(|nh| nh.gw.is_zero2());
        if is_direct || host.is_some_and(|a| own.all.contains(&a)) {
            return Some(Way::Local);
        }
        Some(Way::Via(r))
    }
}

impl OwnAddresses {
    /// Addresses which are not the same in both. One may have moved from one interface to another.
    pub fn differences(&self, old: &OwnAddresses) -> BTreeSet<Ip4> {
        let mut changed = &self.all ^ &old.all;
        changed.extend(&self.loopback ^ &old.loopback);
        changed
    }
}
