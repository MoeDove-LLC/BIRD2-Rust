//! Recursive next hop resolution (hostcache part of `nest/rt-table.c`).

use crate::attrs::{Rta, Rtd};
use crate::table::TableId;
use crate::trie::Trie;
use crate::Core;
use bird_lib::IpAddr;
use std::cell::{Cell, RefCell};
use std::rc::Rc;

/// Address resolved through a table. Entries are shared by all routes with the
/// same next hop and are dropped when only the cache itself holds them.
#[derive(Debug)]
pub struct HostEntry {
    pub addr: IpAddr,
    /// Link-local address used as the gateway when the host is on-link.
    pub link: IpAddr,
    /// Table with routes using the entry.
    pub dep: TableId,
    /// Table used for resolution.
    pub owner: TableId,
    /// Attributes of the route used for resolution.
    pub src: RefCell<Option<Rc<Rta>>>,
    pub dest: Cell<Rtd>,
    /// All next hops of `src` have a gateway.
    pub nexthop_linkable: Cell<bool>,
    pub igp_metric: Cell<u32>,
}

#[derive(Default)]
pub struct HostCache {
    pub(crate) entries: std::collections::HashMap<(IpAddr, IpAddr, TableId), Rc<HostEntry>>,
    /// Prefixes whose change may affect some entry.
    pub(crate) trie: Trie,
}

#[allow(unused_variables)]
impl Core {
    /// `rt_get_hostentry`; `ll` may be `NONE`.
    pub fn rt_get_hostentry(&mut self, tab: TableId, a: IpAddr, ll: IpAddr, dep: TableId) -> Rc<HostEntry> {
        todo!()
    }
    /// Recompute all entries after a change of the table.
    pub(crate) fn rt_update_hostcache(&mut self, tab: TableId) {
        todo!()
    }
}

/// Fill next hop, destination and metric of `a` from the entry, with the given
/// MPLS label stack below labels of the resolving route
/// (`rta_apply_hostentry`).
pub fn rta_apply_hostentry(a: &mut Rta, he: &Rc<HostEntry>, labels: &[u32]) {
    let _ = (a, he, labels);
    todo!()
}
