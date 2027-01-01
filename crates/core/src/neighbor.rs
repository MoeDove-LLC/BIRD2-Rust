//! Neighbor cache (`nest/neighbor.c`).
//!
//! An entry stands for an address used by a protocol: a directly connected
//! host, or our own end of a link (scope `Host`). An entry may be bound to an
//! interface, which is required for link-local addresses.

use crate::dump::Dump;
use crate::iface::{same_iface, IfFlags, Ifa, Iface};
use crate::proto::{PState, ProtoId};
use crate::Core;
use bird_lib::ip::AddrClass;
use bird_lib::{Ip4, Ip6, IpAddr, NetAddr, Scope};
use std::cell::{Cell, RefCell};
use hashbrown::HashMap;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::rc::Rc;

bitflags::bitflags! {
    #[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
    pub struct NeighFlags: u8 {
        /// Keep the entry even if the neighbor is unreachable.
        const STICKY = 1;
        /// Reachable on the interface regardless of address ranges.
        const ONLINK = 2;
        /// Entry for a whole interface.
        const IFACE = 4;
    }
}

/// Neighbor entry. Compare by [`Rc::ptr_eq`].
///
/// Protocols keep their data in maps keyed by an index stored in `data`
/// instead of the `data` pointer and `aux` of the C code.
pub struct Neighbor {
    pub proto: ProtoId,
    pub addr: IpAddr,
    pub ifreq: Option<Rc<Iface>>,
    pub flags: NeighFlags,
    pub iface: RefCell<Option<Rc<Iface>>>,
    pub ifa: RefCell<Option<Rc<Ifa>>>,
    /// `None` for an unreachable neighbor (-1 in C), `Host` for own address.
    pub scope: Cell<Option<Scope>>,
    /// Free for use by the protocol.
    pub data: Cell<u64>,
    /// Maximum prefix length for extra subnet notifications.
    watched_pxlen: Cell<Option<u8>>,
    /// Order of creation.
    seq: u64,
    /// Order of notifications, see [`NeighCache::move_to_end`].
    turn: Cell<u64>,
    /// Interface under which the entry is found, see [`NeighCache::by_iface`].
    link: Cell<Option<*const Iface>>,
}

impl Neighbor {
    pub fn iface(&self) -> Option<Rc<Iface>> {
        self.iface.borrow().clone()
    }
    pub fn is_reachable(&self) -> bool {
        self.scope.get().is_some()
    }
    /// Also notify when a covering subnet up to this length is added or
    /// removed on the current interface. The best address is unaffected.
    pub fn watch_subnets(&self, max_len: u8) {
        self.watched_pxlen.set(Some(max_len));
    }
    fn watches_subnet(&self, a: &Ifa) -> bool {
        self.watched_pxlen.get().is_some_and(|len| {
            a.prefix.pxlen() <= len && !a.has(IfFlags::IA_PEER) && a.prefix.contains(self.addr)
        })
    }
    fn is_on(&self, i: &Rc<Iface>) -> bool {
        self.iface.borrow().as_ref().is_some_and(|x| Rc::ptr_eq(x, i))
    }
    fn reach(&self) -> Reach {
        Reach { scope: self.scope.get(), iface: self.iface(), ifa: self.ifa.borrow().clone() }
    }
    fn set_reach(&self, r: &Reach) {
        self.scope.set(r.scope);
        *self.iface.borrow_mut() = r.iface.clone();
        *self.ifa.borrow_mut() = r.ifa.clone();
    }
}

/// How a neighbor is reachable.
#[derive(Clone, Default)]
struct Reach {
    scope: Option<Scope>,
    iface: Option<Rc<Iface>>,
    ifa: Option<Rc<Ifa>>,
}

impl Reach {
    /// Own address is better than a remote one, which is better than none; for
    /// remote ones the longer prefix wins.
    fn better_than(&self, o: &Reach) -> bool {
        let rank = |s: Option<Scope>| s.map_or(0, |s| if s == Scope::Host { 2 } else { 1 });
        let (a, b) = (rank(self.scope), rank(o.scope));
        a > b || (a == 1 && b == 1 && ifa_better(self.ifa.as_ref(), o.ifa.as_ref()))
    }
}

/// Entries and several indexes of them, so that a change of an interface does not
/// depend on the number of neighbors elsewhere.
#[derive(Default)]
pub struct NeighCache {
    entries: BTreeMap<u64, Rc<Neighbor>>,
    index: HashMap<(ProtoId, IpAddr), Vec<Rc<Neighbor>>>,
    /// Numbers of entries of each protocol
    by_proto: HashMap<ProtoId, BTreeSet<u64>>,
    /// Address and number
    by_addr: BTreeSet<(IpAddr, u64)>,
    /// Numbers of entries which are on an interface now or may be there only. The key
    /// stands for the interface, which exists as long as such entries.
    by_iface: HashMap<*const Iface, BTreeSet<u64>>,
    last_seq: u64,
    last_turn: u64,
    /// Number of entries left by the last cleanup.
    kept: usize,
}

/// So many entries are kept without a search for those which nobody uses.
const FEW_NEIGHBORS: usize = 1024;

impl NeighCache {
    /// Learned routes and those of other routers may have ever new next hops, whose entries would
    /// stay as long as the interface. A cleanup whenever the number has doubled costs little for
    /// each of them.
    fn is_crowded(&self) -> bool {
        self.entries.len() >= (2 * self.kept).max(FEW_NEIGHBORS)
    }
    /// Drop entries which nobody holds and nobody wants to be there until they are reachable.
    fn drop_unused(&mut self) {
        /// References from the lists here
        const OWN: usize = 2;
        let is_unused = |n: &&Rc<Neighbor>| Rc::strong_count(n) == OWN && !n.flags.contains(NeighFlags::STICKY);
        let unused: Vec<_> = self.entries.values().filter(is_unused).cloned().collect();
        unused.iter().for_each(|n| self.remove(n));
        self.kept = self.entries.len();
    }
    fn insert(&mut self, n: Neighbor) -> Rc<Neighbor> {
        self.last_seq += 1;
        let n = Rc::new(Neighbor { seq: self.last_seq, ..n });
        self.move_to_end(&n);
        self.entries.insert(n.seq, n.clone());
        self.index.entry((n.proto, n.addr)).or_default().push(n.clone());
        self.by_proto.entry(n.proto).or_default().insert(n.seq);
        self.by_addr.insert((n.addr, n.seq));
        self.link(&n);
        n
    }
    fn link(&mut self, n: &Neighbor) {
        // The state in the entry is an old one while a hook runs.
        n.link.set(n.ifreq.clone().or_else(|| n.iface()).map(|i| Rc::as_ptr(&i)));
        if let Some(i) = n.link.get() {
            self.by_iface.entry(i).or_default().insert(n.seq);
        }
    }
    fn unlink(&mut self, n: &Neighbor) {
        let Some(i) = n.link.take() else { return };
        if let Some(list) = self.by_iface.get_mut(&i) {
            list.remove(&n.seq);
            if list.is_empty() {
                self.by_iface.remove(&i);
            }
        }
    }
    /// Change the state of an entry.
    fn set_reach(&mut self, n: &Neighbor, r: &Reach) {
        self.unlink(n);
        n.set_reach(r);
        self.link(n);
    }
    /// An entry which went up or down is notified as the last one next time.
    /// Protocols therefore hear about the return of an interface for its neighbors
    /// in the same order as in C, on which the choice from equally good routes
    /// depends.
    fn move_to_end(&mut self, n: &Neighbor) {
        self.last_turn += 1;
        n.turn.set(self.last_turn);
    }
    fn remove(&mut self, n: &Rc<Neighbor>) {
        self.entries.remove(&n.seq);
        self.by_addr.remove(&(n.addr, n.seq));
        self.unlink(n);
        if let Some(list) = self.by_proto.get_mut(&n.proto) {
            list.remove(&n.seq);
        }
        if let Some(list) = self.index.get_mut(&(n.proto, n.addr)) {
            list.retain(|x| !Rc::ptr_eq(x, n));
            if list.is_empty() {
                self.index.remove(&(n.proto, n.addr));
            }
        }
    }
    /// Entries in order of creation.
    pub fn iter(&self) -> impl Iterator<Item = &Rc<Neighbor>> {
        self.entries.values()
    }
    /// Entries in the order in which they are to be notified.
    fn to_notify<'a>(&self, seqs: impl Iterator<Item = &'a u64>) -> Vec<Rc<Neighbor>> {
        let mut list: Vec<_> = seqs.filter_map(|s| self.entries.get(s)).cloned().collect();
        list.sort_unstable_by_key(|n| n.turn.get());
        list
    }
    fn linked(&self, i: &Rc<Iface>) -> impl Iterator<Item = &u64> {
        self.by_iface.get(&Rc::as_ptr(i)).into_iter().flatten()
    }
    fn on_iface(&self, i: &Rc<Iface>) -> Vec<Rc<Neighbor>> {
        let mut list = self.to_notify(self.linked(i));
        list.retain(|n| n.is_on(i));
        list
    }
    fn at_address(&self, addr: IpAddr) -> Vec<Rc<Neighbor>> {
        let same = self.by_addr.range((addr, 0)..=(addr, u64::MAX));
        self.to_notify(same.map(|(_, seq)| seq))
    }
    /// All entries which are connected to the interface or might be there.
    fn near_iface(&self, i: &Rc<Iface>) -> Vec<Rc<Neighbor>> {
        let mut seqs: BTreeSet<u64> = self.linked(i).copied().collect();
        i.addrs.borrow().iter().for_each(|a| self.add_near(a, &mut seqs));
        self.to_notify(seqs.iter())
    }
    /// Entries which may be connected by means of the address. There may be thousands of others
    /// on the interface, for which it does not matter.
    fn near_address(&self, a: &Ifa) -> Vec<Rc<Neighbor>> {
        let mut seqs = BTreeSet::new();
        self.add_near(a, &mut seqs);
        self.to_notify(seqs.iter())
    }
    fn add_near(&self, a: &Ifa, seqs: &mut BTreeSet<u64>) {
        let (first, last) = match a.prefix {
            _ if a.has(IfFlags::IA_PEER) => (a.opposite, a.opposite),
            _ => (a.prefix.prefix(), last_address(&a.prefix)),
        };
        for (lo, hi) in [(first, last), (a.ip, a.ip)] {
            seqs.extend(self.by_addr.range((lo, 0)..=(hi, u64::MAX)).map(|(_, seq)| *seq));
        }
    }
}
/// The highest address of a network.
fn last_address(n: &NetAddr) -> IpAddr {
    match n.prefix() {
        p if p.is_ip4() => p.to_ip4().or(Ip4::mkmask(n.pxlen()).not()).into(),
        p => p.to_ip6().or(Ip6::mkmask(n.pxlen()).not()).into(),
    }
}

fn ifa_better(a: Option<&Rc<Ifa>>, b: Option<&Rc<Ifa>>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => a.prefix.pxlen() > b.prefix.pxlen(),
        (a, None) => a.is_some(),
        _ => false,
    }
}

/// Is the address of the interface itself or of a host connected to it?
fn if_connected(a: IpAddr, i: &Rc<Iface>, flags: NeighFlags) -> Reach {
    let none = Reach::default();
    let on = |scope, ifa: Option<&Rc<Ifa>>| Reach { scope: Some(scope), iface: Some(i.clone()), ifa: ifa.cloned() };
    if flags.contains(NeighFlags::IFACE) {
        return if i.is_up() { on(Scope::Host, None) } else { none };
    }
    let addrs = i.addrs.borrow();
    // Own addresses match even if the interface is down.
    if let Some(b) = addrs.iter().find(|b| b.ip == a) {
        return on(Scope::Host, Some(b));
    }
    if !i.is_up() {
        return none;
    }
    let mut best: Option<&Rc<Ifa>> = None;
    for b in addrs.iter() {
        let matches = if b.has(IfFlags::IA_PEER) { a == b.opposite } else { b.prefix.contains(a) };
        if !matches {
            continue;
        }
        // A broadcast address remains reserved even on overlapping links.
        if a == b.brd && b.is_ipv4_subnet() {
            return none;
        }
        if ifa_better(Some(b), best) {
            best = Some(b);
        }
    }
    match best {
        // The network address of a shorter prefix may be a host on a /31.
        Some(b) if a == b.prefix.prefix() && b.is_ipv4_subnet() => none,
        Some(b) => on(b.scope, Some(b)),
        None if flags.contains(NeighFlags::ONLINK) => match a.classify() {
            Some((_, scope)) => on(scope, None),
            None => none,
        },
        None => none,
    }
}

impl Core {
    /// Search interfaces of the VRF of a protocol (`if_connected_any`). The flag `ONLINK`
    /// needs a given interface.
    fn if_connected_any(&self, pid: ProtoId, a: IpAddr, flags: NeighFlags) -> Reach {
        let p = &self.protos[pid];
        let mut best = Reach::default();
        for i in &self.ifaces.connected_to(a) {
            if !p.vrf_set || i.in_vrf(p.vrf.as_ref()) {
                let r = if_connected(a, i, flags);
                if r.better_than(&best) {
                    best = r;
                }
            }
        }
        best
    }

    fn neigh_cached(
        &self,
        pid: ProtoId,
        a: IpAddr,
        iface: Option<&Rc<Iface>>,
        flags: NeighFlags,
    ) -> Option<&Rc<Neighbor>> {
        self.neighbors.index.get(&(pid, a))?.iter().find(|n| {
            same_iface(n.ifreq.as_ref(), iface) && !(n.flags ^ flags).contains(NeighFlags::ONLINK)
        })
    }

    pub(crate) fn valid_neighbor(a: IpAddr, iface: Option<&Rc<Iface>>, flags: NeighFlags) -> bool {
        if flags.contains(NeighFlags::IFACE) {
            return a.is_zero() && iface.is_some();
        }
        match a.classify() {
            Some((AddrClass::Host, Scope::Host)) => false,
            Some((AddrClass::Host, Scope::Link)) => iface.is_some(),
            Some((AddrClass::Host, _)) => !flags.contains(NeighFlags::ONLINK) || iface.is_some(),
            _ => false,
        }
    }

    /// Where is the address connected now? Returns `None` for an address which
    /// cannot be a neighbor.
    fn neigh_reach(&self, pid: ProtoId, a: IpAddr, iface: Option<&Rc<Iface>>, flags: NeighFlags) -> Option<Reach> {
        if !Self::valid_neighbor(a, iface, flags) {
            return None;
        }
        Some(match iface {
            Some(i) => if_connected(a, i, flags),
            None => self.if_connected_any(pid, a, flags),
        })
    }

    fn neigh_current(
        &self,
        pid: ProtoId,
        a: IpAddr,
        iface: Option<&Rc<Iface>>,
        flags: NeighFlags,
    ) -> Option<Reach> {
        match self.neigh_cached(pid, a, iface, flags) {
            Some(n) => Some(n.reach()),
            None => self.neigh_reach(pid, a, iface, flags),
        }
    }

    /// Scope and interface of a neighbor connected now, without creating an
    /// entry. For filters, which cannot modify the core, and for protocols which do not need
    /// notifications about changes.
    pub fn neigh_lookup(
        &self,
        pid: ProtoId,
        a: IpAddr,
        iface: Option<&Rc<Iface>>,
        flags: NeighFlags,
    ) -> Option<(Scope, Option<Rc<Iface>>)> {
        let r = self.neigh_current(pid, a, iface, flags)?;
        Some((r.scope?, r.iface))
    }

    /// Like [`Core::neigh_lookup`], but return the matching local address.
    /// An on-link neighbor may be reachable without one.
    pub fn neigh_lookup_ifa(
        &self,
        pid: ProtoId,
        a: IpAddr,
        iface: Option<&Rc<Iface>>,
        flags: NeighFlags,
    ) -> Option<(Scope, Option<Rc<Ifa>>)> {
        let r = self.neigh_current(pid, a, iface, flags)?;
        Some((r.scope?, r.ifa))
    }

    /// Find or create an entry (`neigh_find`). Returns `None` for an address
    /// which cannot be a neighbor and, unless [`NeighFlags::STICKY`] is given,
    /// for one which is not connected now.
    ///
    /// Changes are reported to `Proto::neigh_notify` through the deferred queue.
    /// While the hook runs, the entry has the state it had when the change
    /// occurred, so a neighbor lost for a moment is seen as lost.
    pub fn neigh_find(
        &mut self,
        pid: ProtoId,
        a: IpAddr,
        iface: Option<&Rc<Iface>>,
        flags: NeighFlags,
    ) -> Option<Rc<Neighbor>> {
        if let Some(n) = self.neigh_cached(pid, a, iface, flags) {
            return Some(n.clone());
        }
        let r = self.neigh_reach(pid, a, iface, flags)?;
        if r.scope.is_none() && !flags.contains(NeighFlags::STICKY) {
            return None;
        }
        if self.neighbors.is_crowded() {
            self.neighbors.drop_unused();
        }
        Some(self.neighbors.insert(Neighbor {
            proto: pid,
            addr: a,
            ifreq: iface.cloned(),
            flags,
            iface: RefCell::new(r.iface),
            ifa: RefCell::new(r.ifa),
            scope: Cell::new(r.scope),
            data: Cell::new(0),
            watched_pxlen: Cell::new(None),
            seq: 0,
            turn: Cell::new(0),
            link: Cell::new(None),
        }))
    }

    /// The protocol does not need the entry any more. In C, it stays until the protocol is down, so
    /// hosts with ever new addresses fill the memory.
    pub fn neigh_release(&mut self, n: &Rc<Neighbor>) {
        self.neighbors.remove(n);
    }

    /// Queue a notification with the current state of an entry.
    fn neigh_send_notify(&mut self, n: &Rc<Neighbor>) {
        let (n, then) = (n.clone(), n.reach());
        let pid = n.proto;
        let deliver = move |core: &mut Core| {
            if matches!(core.protos[pid].state, PState::Stop | PState::Down) {
                return;
            }
            let latest = n.reach();
            n.set_reach(&then);
            core.with_inst(pid, |p, core| p.neigh_notify(core, &n));
            n.set_reach(&latest);
        };
        self.defer_for(pid, deliver);
    }

    /// Reconsider an entry after a change of the given interface: it goes up,
    /// down, down and up, or it is just notified (`neigh_update`).
    fn neigh_update(&mut self, n: &Rc<Neighbor>, i: &Rc<Iface>, added: Option<&Ifa>) {
        if n.ifreq.as_ref().is_some_and(|x| !Rc::ptr_eq(x, i)) {
            return;
        }
        let Some(p) = self.protos.get(n.proto) else { return };
        // As in `neigh_reach`, a given interface may be in any VRF.
        let is_foreign = n.ifreq.is_none() && p.vrf_set && !i.in_vrf(p.vrf.as_ref());
        if is_foreign && !n.is_on(i) {
            return;
        }
        let old = n.reach();
        // The interface may have moved to another VRF.
        let mut new = if is_foreign { Reach::default() } else { if_connected(n.addr, i, n.flags) };
        let sticky = n.flags.contains(NeighFlags::STICKY);
        if n.is_on(i) {
            // A shorter prefix may still reach the neighbor, but another
            // interface may now be better. Keep this one on ties. A change
            // of scope already retires a non-sticky neighbor below.
            if n.ifreq.is_none() && (sticky || old.scope == new.scope) && old.better_than(&new) {
                let best = self.if_connected_any(n.proto, n.addr, n.flags);
                if best.better_than(&new) {
                    new = best;
                }
            }
        } else if !new.better_than(&old) {
            return;
        }
        if new.scope == old.scope && same_iface(new.iface.as_ref(), old.iface.as_ref()) {
            let same_ifa = match (&new.ifa, &old.ifa) {
                (Some(a), Some(b)) => Rc::ptr_eq(a, b),
                (None, None) => true,
                _ => false,
            };
            if !same_ifa {
                self.neighbors.set_reach(n, &new);
            }
            if !same_ifa || added.is_some_and(|a| n.watches_subnet(a)) {
                self.neigh_send_notify(n);
            }
            return;
        }
        if old.scope.is_some() {
            self.neighbors.set_reach(n, &Reach::default());
            self.neigh_send_notify(n);
            if !sticky {
                self.neighbors.remove(n);
                return;
            }
            self.neighbors.move_to_end(n);
        }
        if new.scope.is_some() {
            self.neighbors.set_reach(n, &new);
            self.neighbors.move_to_end(n);
            self.neigh_send_notify(n);
        }
    }
    /// Entries which may be better off after an interface or its address
    /// appeared: first those connected elsewhere, then unreachable ones.
    fn neigh_update_all(&mut self, i: &Rc<Iface>, near: Vec<Rc<Neighbor>>, added: Option<&Ifa>) {
        let (reachable, others): (Vec<_>, Vec<_>) = near.into_iter().partition(|n| n.is_reachable());
        for n in reachable.into_iter().chain(others) {
            self.neigh_update(&n, i, added);
        }
    }
    pub(crate) fn neigh_if_up(&mut self, i: &Rc<Iface>) {
        self.neigh_update_all(i, self.neighbors.near_iface(i), None)
    }
    pub(crate) fn neigh_ifa_up(&mut self, i: &Rc<Iface>, a: &Ifa) {
        let near = if i.is_up() {
            self.neighbors.near_address(a)
        } else {
            // Only the local address is reachable on a down interface.
            self.neighbors.at_address(a.ip)
        };
        self.neigh_update_all(i, near, Some(a))
    }
    pub(crate) fn neigh_if_down(&mut self, i: &Rc<Iface>) {
        for n in self.neighbors.on_iface(i) {
            self.neigh_update(&n, i, None);
        }
    }
    /// The link state has changed; protocols decide what it means.
    pub(crate) fn neigh_if_link(&mut self, i: &Rc<Iface>) {
        for n in self.neighbors.on_iface(i) {
            self.neigh_send_notify(&n);
        }
    }
    /// An address was removed from the interface.
    pub(crate) fn neigh_ifa_down(&mut self, i: &Rc<Iface>, a: &Rc<Ifa>) {
        for n in self.neighbors.on_iface(i) {
            let affected = n.ifa.borrow().as_ref().is_some_and(|x| Rc::ptr_eq(x, a));
            if affected {
                self.neigh_update(&n, i, None);
            } else if n.watches_subnet(a) {
                self.neigh_send_notify(&n);
            }
        }
        // Removing a subnet can make its reserved addresses usable again.
        // Such neighbors were not necessarily reachable on this interface.
        if i.is_up() {
            for addr in a.reserved_addresses() {
                self.neigh_update_all(i, self.neighbors.at_address(addr), None);
            }
        }
    }

    /// Drop entries of a protocol which is down.
    pub fn neigh_prune(&mut self, pid: ProtoId) {
        for seq in self.neighbors.by_proto.remove(&pid).unwrap_or_default() {
            if let Some(n) = self.neighbors.entries.get(&seq).cloned() {
                self.neighbors.remove(&n);
            }
        }
    }
    /// `dump neighbors` (`neigh_dump_all`)
    pub fn neigh_dump_all(&self, out: &mut Dump<'_>) {
        out.push_str("Known neighbors:\n");
        let name = |i: &Option<Rc<Iface>>| i.as_ref().map_or("[]".to_string(), |i| i.name.clone());
        for n in self.neighbors.iter() {
            let _ = writeln!(
                out,
                "{} {} {} {} scope {}{}{}",
                n.addr,
                name(&n.iface()),
                name(&n.ifreq),
                self.protos.get(n.proto).map_or("?", |p| &p.name),
                n.scope.get().map_or("?", |s| s.text()),
                if n.flags.contains(NeighFlags::STICKY) { " STICKY" } else { "" },
                if n.flags.contains(NeighFlags::ONLINK) { " ONLINK" } else { "" },
            );
        }
        out.push('\n');
    }
}

#[cfg(test)]
mod tests;
