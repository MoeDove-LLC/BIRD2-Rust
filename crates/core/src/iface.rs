//! Interfaces and their addresses (`nest/iface.c`) and interface patterns.

use crate::dump::Dump;
use crate::attrs::{Rta, EA_IFACE_TYPE, IF_TYPE_BRIDGE};
use crate::cli::CliRef;
use crate::proto::{PState, ProtoId, Wants, D_EVENTS, D_IFACES};
use crate::{cli_msg, log_trace, log_warn, trace, Core};
use bird_lib::ip::RouterId;
use bird_lib::{Ip4, Ip6, IpAddr, MacAddr, NetAddr, NetType, Scope};
use std::cell::{Cell, RefCell};
use hashbrown::HashMap;
use std::collections::BTreeMap;
use std::fmt::Write;
use std::rc::Rc;

bitflags::bitflags! {
    /// `IF_*` and `IA_*`
    #[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
    pub struct IfFlags: u32 {
        const UP = 1;
        const MULTIACCESS = 2;
        const BROADCAST = 4;
        const MULTICAST = 8;
        /// Interface disappeared.
        const SHUTDOWN = 0x10;
        const LOOPBACK = 0x20;
        /// Not to be used by routing protocols.
        const IGNORE = 0x40;
        const ADMIN_UP = 0x80;
        const LINK_UP = 0x100;
        const VRF = 0x200;

        const IA_PRIMARY = 0x10000;
        const IA_SECONDARY = 0x20000;
        const IA_PEER = 0x40000;
        const IA_HOST = 0x80000;

        const LOST_ADDR4 = 0x0100_0000;
        const LOST_ADDR6 = 0x0200_0000;
        const LOST_LLV6 = 0x0400_0000;
        const JUST_CREATED = 0x1000_0000;
        const TMP_DOWN = 0x2000_0000;
        const UPDATED = 0x4000_0000;
        const NEEDS_RECALC = 0x8000_0000;
    }

    /// `IF_CHANGE_*`
    #[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
    pub struct IfChange: u32 {
        const UP = 1;
        const DOWN = 2;
        const MTU = 4;
        const CREATE = 8;
        const LINK = 0x10;
        const ADDR4 = 0x100;
        const ADDR6 = 0x200;
        const LLV6 = 0x400;
        const SYSDEP = 0x800;
        const ATTRS = 0x1000;
        const TOO_MUCH = 0x4000_0000;
        const UPDOWN = 1 | 2;
        const PREFERRED = 0x700;
    }
}

/// Interface address. Immutable: a change is a removal and an addition.
#[derive(Debug)]
pub struct Ifa {
    pub iface: std::rc::Weak<Iface>,
    pub prefix: NetAddr,
    pub ip: IpAddr,
    pub brd: IpAddr,
    pub opposite: IpAddr,
    pub scope: Scope,
    pub flags: Cell<IfFlags>,
}

impl Ifa {
    pub fn has(&self, f: IfFlags) -> bool {
        self.flags.get().contains(f)
    }
    pub(crate) fn is_ipv4_subnet(&self) -> bool {
        self.ip.is_ip4() && self.prefix.pxlen() < 31 && !self.has(IfFlags::IA_PEER)
    }
    /// Removing this subnet can make its network and broadcast addresses usable.
    pub(crate) fn reserved_addresses(&self) -> impl Iterator<Item = IpAddr> {
        let subnet = self.is_ipv4_subnet();
        [self.prefix.prefix(), self.brd].into_iter().filter(move |ip| subnet && !ip.is_zero())
    }
}

/// Network interface. Compare by [`Rc::ptr_eq`]; objects stay valid as long as
/// somebody holds them, an interface which disappeared has `SHUTDOWN` set.
#[derive(Debug)]
pub struct Iface {
    pub name: String,
    pub flags: Cell<IfFlags>,
    pub mtu: Cell<u32>,
    /// OS index, zero when unknown (referenced by configuration only).
    pub index: Cell<u32>,
    generation: Cell<u64>,
    pub master_index: Cell<u32>,
    pub master: RefCell<Option<Rc<Iface>>>,
    pub addrs: RefCell<Vec<Rc<Ifa>>>,
    pub addr4: RefCell<Option<Rc<Ifa>>>,
    pub addr6: RefCell<Option<Rc<Ifa>>>,
    pub llv6: RefCell<Option<Rc<Ifa>>>,
    pub lladdr: Cell<MacAddr>,
    pub sysdep: Cell<Ip4>,
    /// Attributes such as interface type or VXLAN parameters.
    pub attrs: RefCell<Option<Rc<Rta>>>,
    /// Interfaces in the list have growing numbers.
    order: Cell<u64>,
    /// Place of the address behind the last one which was looked for
    next_addr: Cell<usize>,
}

impl Iface {
    /// The interface change at which this device acquired its current index.
    /// Names and even indices may be reused after an observed deletion.
    pub fn generation(&self) -> u64 {
        self.generation.get()
    }

    /// Lifetime of this port on its current master. Both interfaces get a fresh
    /// list order on replacement, including a move that keeps the same index.
    /// Compare together with the port and master indices.
    pub fn attachment_generation(&self) -> u64 {
        let master = self.master.borrow();
        self.order.get().max(master.as_ref().map_or(0, |i| i.order.get()))
    }

    pub fn has(&self, f: IfFlags) -> bool {
        self.flags.get().contains(f)
    }
    pub fn is_up(&self) -> bool {
        self.has(IfFlags::UP)
    }
    /// The present address. A scan goes through all of them in the same order as the last one, and
    /// there may be thousands of them, so the next one is tried first.
    fn find_addr(&self, prefix: &NetAddr, ip: IpAddr) -> Option<Rc<Ifa>> {
        let addrs = self.addrs.borrow();
        let is_it = |a: &Rc<Ifa>| a.ip == ip && a.prefix == *prefix;
        let next = self.next_addr.get();
        let place = if addrs.get(next).is_some_and(is_it) { next } else { addrs.iter().position(is_it)? };
        self.next_addr.set(place + 1);
        Some(addrs[place].clone())
    }
    /// `if_in_vrf`
    pub fn in_vrf(self: &Rc<Self>, vrf: Option<&Rc<Iface>>) -> bool {
        if self.has(IfFlags::VRF) {
            vrf.is_some_and(|v| Rc::ptr_eq(v, self))
        } else {
            same_iface(self.master.borrow().as_ref(), vrf)
        }
    }
}

/// Identity of optional interfaces.
pub fn same_iface(a: Option<&Rc<Iface>>, b: Option<&Rc<Iface>>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => Rc::ptr_eq(a, b),
        (None, None) => true,
        _ => false,
    }
}

/// New state of an interface as reported by the kernel.
#[derive(Clone, Debug)]
pub struct IfaceUpdate {
    pub name: String,
    pub index: u32,
    pub flags: IfFlags,
    pub mtu: u32,
    pub master_index: u32,
    pub lladdr: MacAddr,
    pub attrs: Option<Rta>,
}

/// New address as reported by the kernel.
#[derive(Clone, Debug)]
pub struct IfaUpdate {
    pub prefix: NetAddr,
    pub ip: IpAddr,
    pub brd: IpAddr,
    pub opposite: IpAddr,
    pub scope: Scope,
    pub flags: IfFlags,
}

#[derive(Default)]
pub struct IfaceTable {
    /// In order of discovery (`iface_list`).
    pub list: Vec<Rc<Iface>>,
    by_name: HashMap<String, Rc<Iface>>,
    by_index: HashMap<u32, Rc<Iface>>,
    /// Numbers of interfaces with the given index of the master.
    slaves: HashMap<u32, u32>,
    nets: ConnectedNets,
    last_order: u64,
    /// Configured choice of preferred addresses, from protocol `device`.
    pub(crate) preferred: Rc<Vec<Rc<PreferredAddrs>>>,
    /// Some reference to a master interface may be out of date.
    masters_changed: bool,
    /// Indices of interfaces which have got the first slave or lost the last one.
    slaves_changed: Vec<u32>,
    /// Number of changes of interfaces and addresses.
    changes: u64,
}

/// Networks of addresses of all interfaces, so that the search for a neighbor does not
/// depend on the number of interfaces.
#[derive(Default)]
struct ConnectedNets {
    /// Interfaces by a prefix, possibly repeated. IPv4 addresses are in the mapped form.
    ifaces: HashMap<(Ip6, u8), Vec<Rc<Iface>>>,
    /// Lengths of these prefixes with their numbers
    lens: BTreeMap<u8, u32>,
}
impl ConnectedNets {
    /// Addresses connected by `a`: its network or the other end, and `a` itself.
    fn keys(a: &Ifa) -> [(Ip6, u8); 2] {
        let host = |ip: IpAddr| (ip.to_ip6(), 128);
        let n = &a.prefix;
        let net = match n.net_type() {
            _ if a.has(IfFlags::IA_PEER) => host(a.opposite),
            NetType::Ip4 => (n.prefix().to_ip6(), n.pxlen().saturating_add(96)),
            _ => (n.prefix().to_ip6(), n.pxlen()),
        };
        [host(a.ip), net]
    }
    fn covering(&self, (ip, len): (Ip6, u8)) -> impl Iterator<Item = &Rc<Iface>> {
        self.lens
            .range(..=len)
            .filter_map(move |(&len, _)| self.ifaces.get(&(ip.and(Ip6::mkmask(len)), len)))
            .flatten()
    }
    fn add(&mut self, i: &Rc<Iface>, a: &Ifa) {
        for (ip, len) in Self::keys(a) {
            self.ifaces.entry((ip, len)).or_default().push(i.clone());
            *self.lens.entry(len).or_default() += 1;
        }
    }
    fn remove(&mut self, i: &Rc<Iface>, a: &Ifa) {
        for key in Self::keys(a) {
            let Some(list) = self.ifaces.get_mut(&key) else { continue };
            if let Some(pos) = list.iter().position(|x| Rc::ptr_eq(x, i)) {
                list.swap_remove(pos);
            }
            if list.is_empty() {
                self.ifaces.remove(&key);
            }
            if let Some(count) = self.lens.get_mut(&key.1) {
                *count -= 1;
                if *count == 0 {
                    self.lens.remove(&key.1);
                }
            }
        }
    }
}

impl IfaceTable {
    /// Interfaces with an address or a network which contains the given one, in the order
    /// of the list.
    pub(crate) fn connected_to(&self, a: IpAddr) -> Vec<Rc<Iface>> {
        let mut list: Vec<_> = self.covering_ip(a).cloned().collect();
        list.sort_unstable_by_key(|i| i.order.get());
        list.dedup_by_key(|i| i.order.get());
        list
    }
    pub(crate) fn covering_ip(&self, ip: IpAddr) -> impl Iterator<Item = &Rc<Iface>> {
        self.nets.covering((ip.to_ip6(), 128))
    }
    /// Interfaces on which a newly connected address or network may
    /// have a less specific match, including point-to-point peers.
    pub(crate) fn covering(&self, a: &Ifa) -> impl Iterator<Item = &Rc<Iface>> {
        ConnectedNets::keys(a).into_iter().flat_map(|key| self.nets.covering(key))
    }
    fn next_order(&mut self) -> u64 {
        self.last_order += 1;
        self.last_order
    }
    fn insert(&mut self, name: &str) -> Rc<Iface> {
        let i = Rc::new(Iface {
            name: name.into(),
            flags: Cell::new(IfFlags::SHUTDOWN),
            mtu: Cell::new(0),
            index: Cell::new(0),
            generation: Cell::new(0),
            master_index: Cell::new(0),
            master: RefCell::new(None),
            addrs: Default::default(),
            addr4: Default::default(),
            addr6: Default::default(),
            llv6: Default::default(),
            lladdr: Cell::new(MacAddr::default()),
            sysdep: Cell::new(Ip4(0)),
            attrs: RefCell::new(None),
            order: Cell::new(self.next_order()),
            next_addr: Cell::new(0),
        });
        self.list.push(i.clone());
        self.by_name.insert(name.into(), i.clone());
        i
    }
    fn set_index(&mut self, i: &Rc<Iface>, index: u32) {
        let old = i.index.replace(index);
        if old != index {
            i.generation.set(self.changes);
        }
        self.masters_changed |= self.slaves.contains_key(&old) || self.slaves.contains_key(&index);
        if self.by_index.get(&old).is_some_and(|x| Rc::ptr_eq(x, i)) {
            self.by_index.remove(&old);
        }
        if index != 0 {
            self.by_index.insert(index, i.clone());
        }
    }
    fn set_master_index(&mut self, i: &Iface, index: u32) {
        let old = i.master_index.replace(index);
        if old == index {
            return;
        }
        self.masters_changed = true;
        if let Some(count) = self.slaves.get_mut(&old) {
            *count -= 1;
            if *count == 0 {
                self.slaves.remove(&old);
                self.slaves_changed.push(old);
            }
        }
        if index != 0 {
            let count = self.slaves.entry(index).or_default();
            *count += 1;
            if *count == 1 {
                self.slaves_changed.push(index);
            }
        }
    }
    fn is_empty_bridge(&self, i: &Iface) -> bool {
        let attrs = i.attrs.borrow();
        let is_bridge = attrs.as_ref().is_some_and(|a| a.eattrs.get_int(EA_IFACE_TYPE, 0) == IF_TYPE_BRIDGE);
        is_bridge && !self.slaves.contains_key(&i.index.get())
    }
    fn move_to_end(&mut self, i: &Rc<Iface>) {
        self.list.retain(|x| !Rc::ptr_eq(x, i));
        self.list.push(i.clone());
        i.order.set(self.next_order());
    }
    /// Forget interfaces which disappeared and are not referenced from outside.
    fn drop_unused(&mut self) {
        let mut gone = vec![];
        self.list.retain(|i| {
            let by_index = self.by_index.get(&i.index.get()).is_some_and(|x| Rc::ptr_eq(x, i));
            let unused = i.has(IfFlags::SHUTDOWN) && Rc::strong_count(i) == 2 + by_index as usize;
            if unused {
                gone.push((i.name.clone(), i.index.get(), by_index));
            }
            !unused
        });
        for (name, index, by_index) in gone {
            self.by_name.remove(&name);
            if by_index {
                self.by_index.remove(&index);
            }
        }
    }
}

/// Block `interface "eth*" { preferred 10.0.0.1; }` of protocol `device`
/// (`struct kif_iface_config`). Addresses not configured are
/// [`IpAddr::NONE`].
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct PreferredAddrs {
    pub patt: IfacePatt,
    pub ip4: IpAddr,
    pub ip6: IpAddr,
    /// IPv6 link-local address.
    pub ll6: IpAddr,
}
impl HasIfacePatt for PreferredAddrs {
    fn patt(&self) -> &IfacePatt {
        &self.patt
    }
}

/// Properties of an interface which are replaced by an update.
struct IfaceState {
    flags: IfFlags,
    mtu: u32,
    index: u32,
    master_index: u32,
    master: Option<Rc<Iface>>,
    lladdr: MacAddr,
    attrs: Option<Rc<Rta>>,
}

/// Flags whose change does not make another interface of it.
const SOFT_FLAGS: IfFlags = IfFlags::UP
    .union(IfFlags::SHUTDOWN)
    .union(IfFlags::UPDATED)
    .union(IfFlags::ADMIN_UP)
    .union(IfFlags::LINK_UP)
    .union(IfFlags::JUST_CREATED)
    .union(KEPT_FLAGS);
/// Private flags of the core kept by an update.
const KEPT_FLAGS: IfFlags = IfFlags::TMP_DOWN.union(RECALC_FLAGS);
/// Preferred addresses have to be chosen again.
const RECALC_FLAGS: IfFlags = IfFlags::NEEDS_RECALC
    .union(IfFlags::LOST_ADDR4)
    .union(IfFlags::LOST_ADDR6)
    .union(IfFlags::LOST_LLV6);

impl IfaceState {
    /// `if_recalc_flags`
    fn with_up_flag(mut self) -> IfaceState {
        self.flags = flags_with_up(self.flags, self.master_index, self.master.is_some());
        self
    }
    /// `if_what_changed`
    fn changes(&self, i: &Iface) -> IfChange {
        let diff = i.flags.get() ^ self.flags;
        if diff.intersects(!SOFT_FLAGS)
            || i.index.get() != self.index
            || !same_iface(i.master.borrow().as_ref(), self.master.as_ref())
        {
            return IfChange::TOO_MUCH;
        }
        let mut c = IfChange::empty();
        if diff.contains(IfFlags::UP) {
            c |= if i.is_up() { IfChange::DOWN } else { IfChange::UP };
        }
        c.set(IfChange::LINK, diff.contains(IfFlags::LINK_UP));
        c.set(IfChange::MTU, i.mtu.get() != self.mtu);
        c.set(IfChange::ATTRS, *i.attrs.borrow() != self.attrs);
        c
    }
}

/// An interface is up when it is so administratively, its addresses are known
/// and it does not belong to an unknown VRF or bridge.
fn flags_with_up(mut f: IfFlags, master_index: u32, master_known: bool) -> IfFlags {
    let up = f.contains(IfFlags::ADMIN_UP)
        && !f.intersects(IfFlags::SHUTDOWN | IfFlags::TMP_DOWN)
        && (master_index == 0 || master_known);
    f.set(IfFlags::UP, up);
    f
}

/// Notifications go through the deferred queue. A hook therefore sees the
/// latest state of the interface, which may be newer than the reported change;
/// what happened is in its argument `change`.
impl Core {
    /// A number which is different after any change of interfaces and addresses. What was
    /// found out about a next hop is valid as long as it stays the same.
    pub fn if_generation(&self) -> u64 {
        self.ifaces.changes
    }
    pub fn if_find_by_index(&self, index: u32) -> Option<Rc<Iface>> {
        self.ifaces.by_index.get(&index).filter(|i| !i.has(IfFlags::SHUTDOWN)).cloned()
    }
    pub fn if_find_by_name(&self, name: &str) -> Option<Rc<Iface>> {
        self.ifaces.by_name.get(name).filter(|i| !i.has(IfFlags::SHUTDOWN)).cloned()
    }
    /// Has the link of an interface not failed? A bridge without ports has no carrier, but it has no
    /// link either. It is used instead of a loopback, or for virtual hosts which may be stopped.
    pub fn if_has_link(&self, i: &Iface) -> bool {
        i.has(IfFlags::LINK_UP) || self.ifaces.is_empty_bridge(i)
    }
    /// Tell protocols about bridges for which [`Core::if_has_link`] has changed with their ports.
    fn if_notify_slaves(&mut self) {
        for index in std::mem::take(&mut self.ifaces.slaves_changed) {
            let master = self.if_find_by_index(index).filter(|i| i.is_up() && !i.has(IfFlags::LINK_UP));
            if let Some(i) = master.filter(|i| i.attrs.borrow().is_some()) {
                self.if_notify_change(IfChange::LINK, &i);
            }
        }
    }
    /// Find or create a placeholder with zero index (`if_get_by_name`). It turns
    /// into a real interface when that appears.
    pub fn if_get_by_name(&mut self, name: &str) -> Rc<Iface> {
        match self.ifaces.by_name.get(name) {
            Some(i) => i.clone(),
            None => self.ifaces.insert(name),
        }
    }

    /// Protocols which should hear about changes of an interface. Those which
    /// are just starting get everything by [`Core::if_feed`] later.
    fn if_listeners(&self, i: &Rc<Iface>, wants: Wants) -> Vec<ProtoId> {
        let hears = |pid: &ProtoId| {
            let p = &self.protos[*pid];
            p.state != PState::Down
                && !p.do_start
                && p.wants.contains(wants)
                && (!p.vrf_set || i.in_vrf(p.vrf.as_ref()))
        };
        self.proto_order.iter().copied().filter(hears).collect()
    }
    /// `if_send_notify`
    fn if_send_notify(&mut self, pid: ProtoId, c: IfChange, i: &Rc<Iface>) {
        let i = i.clone();
        let deliver = move |core: &mut Core| {
            if core.protos[pid].state == PState::Down {
                return;
            }
            let p = &core.protos[pid];
            if p.debug & D_IFACES != 0 {
                log_trace!("{} < interface {} {}", p.name, i.name, change_text(c));
            }
            core.with_inst(pid, |p, core| p.if_notify(core, c, &i));
        };
        self.defer_for(pid, deliver);
    }
    /// `ifa_send_notify`
    fn ifa_send_notify(&mut self, pid: ProtoId, c: IfChange, i: &Rc<Iface>, a: &Rc<Ifa>) {
        let (i, a) = (i.clone(), a.clone());
        let deliver = move |core: &mut Core| {
            if core.protos[pid].state == PState::Down {
                return;
            }
            let p = &core.protos[pid];
            if p.debug & D_IFACES != 0 {
                let what = if c.contains(IfChange::UP) { "added" } else { "removed" };
                log_trace!("{} < address {} on interface {} {what}", p.name, a.prefix, i.name);
            }
            core.with_inst(pid, |p, core| p.ifa_notify(core, c, &a));
        };
        self.defer_for(pid, deliver);
    }
    /// Tell protocols about an address (`ifa_notify_change_`).
    fn ifa_notify_protos(&mut self, c: IfChange, i: &Rc<Iface>, a: &Rc<Ifa>) {
        for pid in self.if_listeners(i, Wants::ADDRS) {
            self.ifa_send_notify(pid, c, i, a);
        }
    }
    /// `if_notify_change`. For an interface going down, neighbors hear first,
    /// then addresses, then the interface; the reverse when it comes up.
    fn if_notify_change(&mut self, c: IfChange, i: &Rc<Iface>) {
        let addrs = i.addrs.borrow().clone();
        if c.intersects(IfChange::UPDOWN | IfChange::LINK) {
            self.rt_iface_changed(i, if c.contains(IfChange::UP) { &addrs } else { &[] });
        }
        if c.contains(IfChange::DOWN) {
            self.neigh_if_down(i);
            addrs.iter().for_each(|a| self.ifa_notify_protos(IfChange::DOWN, i, a));
        }
        for pid in self.if_listeners(i, Wants::IFACES) {
            self.if_send_notify(pid, c, i);
        }
        if c.contains(IfChange::UP) {
            addrs.iter().for_each(|a| self.ifa_notify_protos(IfChange::UP, i, a));
            self.neigh_if_up(i);
        }
        if c & (IfChange::UPDOWN | IfChange::LINK) == IfChange::LINK {
            self.neigh_if_link(i);
        }
    }
    /// `if_change_flags`
    fn if_change_flags(&mut self, i: &Rc<Iface>, flags: IfFlags) {
        self.ifaces.changes += 1;
        let was_up = i.is_up();
        i.flags.set(flags_with_up(flags, i.master_index.get(), i.master.borrow().is_some()));
        if i.is_up() != was_up {
            self.if_notify_change(if was_up { IfChange::DOWN } else { IfChange::UP }, i);
        }
    }

    /// Create or update after a kernel notification. Protocols are notified
    /// through the deferred queue.
    ///
    /// A new interface stays down until [`Core::if_end_partial_update`] or
    /// [`Core::if_end_update`], when its addresses are known.
    pub fn if_update(&mut self, new: IfaceUpdate) -> Rc<Iface> {
        self.ifaces.changes += 1;
        let master = if new.master_index != 0 { self.if_find_by_index(new.master_index) } else { None };
        let state = IfaceState {
            flags: new.flags,
            mtu: new.mtu,
            index: new.index,
            master_index: new.master_index,
            master,
            lladdr: new.lladdr,
            attrs: new.attrs.filter(|a| !a.eattrs.is_empty()).map(Rc::new),
        };
        match self.ifaces.by_name.get(&new.name).cloned() {
            Some(i) => {
                self.if_apply(&i, state);
                i
            }
            None => {
                let i = self.ifaces.insert(&new.name);
                self.if_replace(&i, state);
                i
            }
        }
    }
    fn if_apply(&mut self, i: &Rc<Iface>, new: IfaceState) {
        let new = new.with_up_flag();
        let c = new.changes(i);
        if c.contains(IfChange::TOO_MUCH) {
            // Another interface of the same name in fact: down and up again.
            self.if_change_flags(i, i.flags.get() | IfFlags::TMP_DOWN);
            self.ifaces.move_to_end(i);
            self.if_replace(i, new);
            return;
        }
        // An interface waiting for its addresses is not up yet.
        let kept = i.flags.get() & KEPT_FLAGS;
        let mut c = c;
        if kept.contains(IfFlags::TMP_DOWN) {
            c.remove(IfChange::UPDOWN);
        }
        i.flags.set(new.flags | kept | IfFlags::UPDATED);
        if kept.contains(IfFlags::TMP_DOWN) {
            i.flags.set(i.flags.get() - IfFlags::UP);
        }
        i.mtu.set(new.mtu);
        self.ifaces.set_master_index(i, new.master_index);
        i.lladdr.set(new.lladdr);
        *i.attrs.borrow_mut() = new.attrs;
        if !c.is_empty() {
            self.if_notify_change(c, i);
        }
        if i.has(IfFlags::SHUTDOWN) {
            self.if_forget_addrs(i);
        }
    }
    /// Give an interface which is down a new identity.
    fn if_replace(&mut self, i: &Rc<Iface>, new: IfaceState) {
        self.ifaces.changes += 1;
        let kept = i.flags.get() & KEPT_FLAGS;
        i.flags.set((new.flags - IfFlags::UP) | kept | IfFlags::UPDATED | IfFlags::TMP_DOWN);
        i.mtu.set(new.mtu);
        self.ifaces.set_index(i, new.index);
        self.ifaces.set_master_index(i, new.master_index);
        *i.master.borrow_mut() = new.master;
        i.lladdr.set(new.lladdr);
        *i.attrs.borrow_mut() = new.attrs;
        if i.has(IfFlags::SHUTDOWN) {
            self.if_forget_addrs(i);
        }
    }
    /// An interface which disappeared has no addresses, so nothing can match
    /// them. Protocols heard about it when the interface went down.
    fn if_forget_addrs(&mut self, i: &Rc<Iface>) {
        let addrs = i.addrs.borrow().clone();
        for a in addrs {
            self.ifa_delete(i, &a.prefix, a.ip);
        }
        i.flags.set(i.flags.get() - RECALC_FLAGS);
    }
    /// The kernel has removed an interface (`if_delete`).
    pub fn if_delete(&mut self, i: &Rc<Iface>) {
        self.ifaces.changes += 1;
        self.if_change_flags(i, (i.flags.get() - IfFlags::ADMIN_UP) | IfFlags::SHUTDOWN);
        self.if_forget_addrs(i);
        self.ifaces.set_index(i, 0);
        self.ifaces.set_master_index(i, 0);
        *i.master.borrow_mut() = None;
        *i.attrs.borrow_mut() = None;
        self.if_notify_slaves();
    }

    /// `ifa_update`
    pub fn ifa_update(&mut self, i: &Rc<Iface>, new: IfaUpdate) -> Rc<Ifa> {
        const KIND: IfFlags = IfFlags::IA_SECONDARY.union(IfFlags::IA_PEER).union(IfFlags::IA_HOST);
        let old = i.find_addr(&new.prefix, new.ip);
        if let Some(a) = old {
            if a.brd == new.brd
                && a.opposite == new.opposite
                && a.scope == new.scope
                && !(a.flags.get() ^ new.flags).intersects(KIND)
            {
                a.flags.set(a.flags.get() | IfFlags::UPDATED);
                return a;
            }
            self.ifa_delete(i, &new.prefix, new.ip);
        }
        if new.prefix.net_type() == NetType::Ip4 && i.has(IfFlags::BROADCAST) && new.brd.is_zero() {
            log_warn!("Missing broadcast address for interface {}", i.name);
        }
        self.ifaces.changes += 1;
        let a = Rc::new(Ifa {
            iface: Rc::downgrade(i),
            prefix: new.prefix,
            ip: new.ip,
            brd: new.brd,
            opposite: new.opposite,
            scope: new.scope,
            flags: Cell::new((new.flags - IfFlags::IA_PRIMARY) | IfFlags::UPDATED),
        });
        i.addrs.borrow_mut().push(a.clone());
        self.ifaces.nets.add(i, &a);
        i.flags.set(i.flags.get() | IfFlags::NEEDS_RECALC);
        if !i.has(IfFlags::TMP_DOWN) {
            self.rt_iface_changed(i, std::slice::from_ref(&a));
            if i.is_up() {
                self.ifa_notify_protos(IfChange::CREATE | IfChange::UP, i, &a);
            }
            self.neigh_ifa_up(i, &a);
        }
        a
    }
    /// `ifa_delete`
    pub fn ifa_delete(&mut self, i: &Rc<Iface>, prefix: &NetAddr, ip: IpAddr) {
        let pos = i.addrs.borrow().iter().position(|a| a.ip == ip && a.prefix == *prefix);
        let Some(pos) = pos else { return };
        self.ifaces.changes += 1;
        let a = i.addrs.borrow_mut().remove(pos);
        self.ifaces.nets.remove(i, &a);
        for (slot, lost) in [
            (&i.addr4, IfFlags::LOST_ADDR4),
            (&i.addr6, IfFlags::LOST_ADDR6),
            (&i.llv6, IfFlags::LOST_LLV6),
        ] {
            // Loss of a preferred address is reported even if the same address
            // comes back before the end of the update.
            if slot.borrow().as_ref().is_some_and(|x| Rc::ptr_eq(x, &a)) {
                slot.borrow_mut().take();
                i.flags.set(i.flags.get() | lost | IfFlags::NEEDS_RECALC);
            }
        }
        self.rt_ifa_removed(i, &a);
        // Own addresses are neighbors even when the interface is down.
        self.neigh_ifa_down(i, &a);
        if i.is_up() {
            self.ifa_notify_protos(IfChange::DOWN, i, &a);
        }
    }

    /// Begin a scan: everything not touched until [`Core::if_end_update`] is
    /// removed there.
    pub fn if_start_update(&mut self) {
        for i in &self.ifaces.list {
            i.flags.set(i.flags.get() - IfFlags::UPDATED);
            i.addrs.borrow().iter().for_each(|a| a.flags.set(a.flags.get() - IfFlags::UPDATED));
        }
    }
    /// Finish a change reported outside of a scan.
    pub fn if_end_partial_update(&mut self, i: &Rc<Iface>) {
        self.if_resolve_masters();
        self.if_settle(i);
        self.if_notify_slaves();
    }
    fn if_settle(&mut self, i: &Rc<Iface>) {
        if i.has(IfFlags::NEEDS_RECALC) {
            self.if_recalc_preferred(i);
        }
        if i.has(IfFlags::TMP_DOWN) {
            self.if_change_flags(i, i.flags.get() - IfFlags::TMP_DOWN);
            // No UP notification when the interface stays down. Its own
            // addresses may still have appeared or changed VRF.
            if !i.is_up() && !i.addrs.borrow().is_empty() {
                let addrs = i.addrs.borrow().clone();
                self.rt_iface_changed(i, &addrs);
                for a in addrs {
                    self.neigh_ifa_up(i, &a);
                }
            }
        }
    }
    pub fn if_end_update(&mut self) {
        self.if_resolve_masters();
        for i in self.ifaces.list.clone() {
            if !i.has(IfFlags::UPDATED) {
                if !i.has(IfFlags::SHUTDOWN) {
                    self.if_delete(&i);
                }
                continue;
            }
            let stale: Vec<_> =
                i.addrs.borrow().iter().filter(|a| !a.flags.get().contains(IfFlags::UPDATED)).cloned().collect();
            stale.iter().for_each(|a| self.ifa_delete(&i, &a.prefix, a.ip));
            self.if_settle(&i);
        }
        self.if_notify_slaves();
        self.ifaces.drop_unused();
    }
    /// Update references to master interfaces, which may be reported later than
    /// their slaves.
    fn if_resolve_masters(&mut self) {
        if !std::mem::take(&mut self.ifaces.masters_changed) {
            return;
        }
        for i in self.ifaces.list.clone() {
            let index = i.master_index.get();
            let master = if index != 0 { self.if_find_by_index(index) } else { None };
            if i.has(IfFlags::SHUTDOWN) || same_iface(i.master.borrow().as_ref(), master.as_ref()) {
                continue;
            }
            let updated = i.flags.get() & IfFlags::UPDATED;
            let state = IfaceState {
                flags: i.flags.get() - KEPT_FLAGS,
                mtu: i.mtu.get(),
                index: i.index.get(),
                master_index: index,
                master,
                lladdr: i.lladdr.get(),
                attrs: i.attrs.borrow().clone(),
            };
            self.if_apply(&i, state);
            i.flags.set((i.flags.get() - IfFlags::UPDATED) | updated);
            self.if_settle(&i);
        }
    }
    /// The device protocol has gone: forget all interfaces (`if_flush_ifaces`).
    pub(crate) fn if_flush(&mut self, pid: ProtoId) {
        trace!(self, pid, D_EVENTS, "Flushing interfaces");
        self.if_start_update();
        self.if_end_update();
    }

    /// Tell a starting protocol about all existing interfaces (`if_feed_baby`).
    pub fn if_feed(&mut self, pid: ProtoId) {
        let p = &self.protos[pid];
        let (wants, vrf_set, vrf) = (p.wants, p.vrf_set, p.vrf.clone());
        for i in self.ifaces.list.clone() {
            if vrf_set && !i.in_vrf(vrf.as_ref()) {
                continue;
            }
            let up = if i.is_up() { IfChange::UP } else { IfChange::empty() };
            if wants.contains(Wants::IFACES) {
                self.if_send_notify(pid, IfChange::CREATE | up, &i);
            }
            if i.is_up() && wants.contains(Wants::ADDRS) {
                for a in i.addrs.borrow().iter() {
                    self.ifa_send_notify(pid, IfChange::CREATE | IfChange::UP, &i, a);
                }
            }
        }
    }

    /// Use a new configuration of preferred addresses and choose them again
    /// (`if_recalc_all_preferred_addresses`).
    pub fn if_set_preferred(&mut self, cf: Rc<Vec<Rc<PreferredAddrs>>>) {
        self.ifaces.preferred = cf;
        for i in self.ifaces.list.clone() {
            self.if_recalc_preferred(&i);
            if i.has(IfFlags::TMP_DOWN) {
                self.if_change_flags(&i, i.flags.get() - IfFlags::TMP_DOWN);
            }
        }
    }
    /// Choose the address of each family used by protocols: the configured one,
    /// the current one, or the first one (`if_recalc_preferred`).
    fn if_recalc_preferred(&mut self, i: &Rc<Iface>) {
        let cf = iface_patt_find(&self.ifaces.preferred, i, None).cloned();
        let (mut ip4, ip6, ll6) = cf.map_or((IpAddr::NONE, IpAddr::NONE, IpAddr::NONE), |c| (c.ip4, c.ip6, c.ll6));
        if ip4.is_zero() && i.sysdep.get() != Ip4(0) {
            ip4 = i.sysdep.get().into();
        }
        let is_ll = |a: &Ifa| !a.ip.is_ip4() && a.ip.is_link_local();
        let mut c = IfChange::empty();
        c.set(IfChange::ADDR4, choose_addr(i, &i.addr4, ip4, IfFlags::LOST_ADDR4, |a| a.ip.is_ip4()));
        c.set(
            IfChange::ADDR6,
            choose_addr(i, &i.addr6, ip6, IfFlags::LOST_ADDR6, |a| !a.ip.is_ip4() && !is_ll(a)),
        );
        c.set(IfChange::LLV6, choose_addr(i, &i.llv6, ll6, IfFlags::LOST_LLV6, is_ll));
        i.flags.set(i.flags.get() - RECALC_FLAGS);
        if !c.is_empty() {
            self.if_notify_change(c, i);
        }
    }

    /// Lowest IPv4 address of an interface which is up administratively, zero
    /// when there is none (`if_choose_router_id`).
    pub fn if_choose_router_id(&self, mask: Option<&IfacePatt>, old_id: u32) -> u32 {
        self.choose_router_id(mask, old_id, &crate::log::log_msg)
    }

    pub(crate) fn choose_router_id(
        &self,
        mask: Option<&IfacePatt>,
        old_id: u32,
        report: crate::conf::Report<'_>,
    ) -> u32 {
        let mut best: Option<(u32, &str)> = None;
        for i in &self.ifaces.list {
            if !i.has(IfFlags::ADMIN_UP) || i.has(IfFlags::SHUTDOWN) {
                continue;
            }
            for a in i.addrs.borrow().iter() {
                let id = a.ip.to_ip4().0;
                if a.prefix.net_type() == NetType::Ip4
                    && !a.flags.get().contains(IfFlags::IA_SECONDARY)
                    && a.scope > Scope::Link
                    && mask.is_none_or(|m| m.matches(i, Some(a)))
                    && best.is_none_or(|b| id < b.0)
                {
                    best = Some((id, &i.name));
                }
            }
        }
        let Some((id, name)) = best else { return 0 };
        if id != old_id {
            report(
                crate::log::Level::Info,
                format_args!("Chosen router ID {} according to interface {name}", RouterId(id)),
            );
        }
        id
    }

    /// `show interfaces` (`if_show`)
    pub fn if_show(&self, cli: &CliRef) {
        for i in self.ifaces.list.iter().filter(|i| !i.has(IfFlags::SHUTDOWN)) {
            let master = match &*i.master.borrow() {
                Some(m) => format!(" master={}", m.name),
                None if i.master_index.get() != 0 => format!(" master=#{}", i.master_index.get()),
                None => String::new(),
            };
            cli_msg!(cli, -1001, "{} {} (index={}{master})", i.name, up_down(i), i.index.get());
            let opt = |f, text| if i.has(f) { text } else { "" };
            cli_msg!(
                cli,
                -1004,
                "\t{}{}{} Admin{} Link{}{}{} MTU={}",
                if i.has(IfFlags::MULTIACCESS) { "MultiAccess" } else { "PtP" },
                opt(IfFlags::BROADCAST, " Broadcast"),
                opt(IfFlags::MULTICAST, " Multicast"),
                if i.has(IfFlags::ADMIN_UP) { "Up" } else { "Down" },
                if i.has(IfFlags::LINK_UP) { "Up" } else { "Down" },
                opt(IfFlags::LOOPBACK, " Loopback"),
                opt(IfFlags::IGNORE, " Ignored"),
                i.mtu.get()
            );
            let addrs = i.addrs.borrow();
            let (ip4, ip6): (Vec<_>, Vec<_>) = addrs.iter().partition(|a| a.prefix.net_type() == NetType::Ip4);
            ip4.iter().chain(&ip6).for_each(|a| show_addr(cli, a));
        }
        cli.end();
    }
    /// `show interfaces summary` (`if_show_summary`)
    pub fn if_show_summary(&self, cli: &CliRef) {
        cli_msg!(cli, -2005, "{:<10} {:<6} {:<18} {}", "Interface", "State", "IPv4 address", "IPv6 address");
        let text = |a: &RefCell<Option<Rc<Ifa>>>| {
            a.borrow().as_ref().map_or(String::new(), |a| format!("{}/{}", a.ip, a.prefix.pxlen()))
        };
        for i in self.ifaces.list.iter().filter(|i| !i.has(IfFlags::SHUTDOWN)) {
            let (a4, a6) = (text(&i.addr4), text(&i.addr6));
            cli_msg!(cli, -1005, "{:<10} {:<6} {a4:<18} {a6}", i.name, up_down(i));
        }
        cli.end();
    }
    /// `dump interfaces` (`if_dump_all`)
    pub fn if_dump_all(&self, out: &mut Dump<'_>) {
        out.push_str("Known network interfaces:\n");
        for i in &self.ifaces.list {
            let flags = dump_flags(i.flags.get(), &IFACE_FLAGS);
            let state = if i.is_up() { "UP" } else { "DOWN" };
            let _ = writeln!(out, "IF{}: {} {state}{flags} MTU={}", i.index.get(), i.name, i.mtu.get());
            for a in i.addrs.borrow().iter() {
                let flags = dump_flags(a.flags.get(), &ADDR_FLAGS);
                let _ = writeln!(out, "\t{}, net {} bc {} -> {}{flags}", a.ip, a.prefix, a.brd, a.opposite);
            }
        }
        let id = self.config.as_ref().map_or(0, |c| c.router_id.get());
        let _ = writeln!(out, "Router ID: {id:08x}");
    }
}

/// Names of flags in dumps
const IFACE_FLAGS: [(IfFlags, &str); 10] = [
    (IfFlags::SHUTDOWN, "SHUTDOWN"),
    (IfFlags::ADMIN_UP, "ADMIN-UP"),
    (IfFlags::LINK_UP, "LINK-UP"),
    (IfFlags::MULTIACCESS, "MA"),
    (IfFlags::BROADCAST, "BC"),
    (IfFlags::MULTICAST, "MC"),
    (IfFlags::LOOPBACK, "LOOP"),
    (IfFlags::IGNORE, "IGN"),
    (IfFlags::VRF, "VRF"),
    (IfFlags::TMP_DOWN, "TDOWN"),
];
const ADDR_FLAGS: [(IfFlags, &str); 4] = [
    (IfFlags::IA_PRIMARY, "PRIMARY"),
    (IfFlags::IA_SECONDARY, "SEC"),
    (IfFlags::IA_HOST, "HOST"),
    (IfFlags::IA_PEER, "PEER"),
];
fn dump_flags(flags: IfFlags, names: &[(IfFlags, &str)]) -> String {
    names.iter().filter(|(f, _)| flags.contains(*f)).map(|(_, name)| format!(" {name}")).collect()
}

/// Choose among addresses of one family; returns whether protocols should know.
fn choose_addr(
    i: &Iface,
    slot: &RefCell<Option<Rc<Ifa>>>,
    wanted: IpAddr,
    lost: IfFlags,
    family: impl Fn(&Ifa) -> bool,
) -> bool {
    let old = slot.borrow().clone();
    let mut new = old.clone();
    for a in i.addrs.borrow().iter() {
        if a.flags.get().contains(IfFlags::IA_SECONDARY) || !family(a) {
            continue;
        }
        if new.is_none() || a.ip == wanted {
            new = Some(a.clone());
        }
    }
    let same = match (&old, &new) {
        (Some(a), Some(b)) => Rc::ptr_eq(a, b),
        (None, None) => true,
        _ => false,
    };
    if same && !i.has(lost) {
        return false;
    }
    if let Some(a) = old {
        a.flags.set(a.flags.get() - IfFlags::IA_PRIMARY);
    }
    if let Some(a) = &new {
        a.flags.set(a.flags.get() | IfFlags::IA_PRIMARY);
    }
    *slot.borrow_mut() = new;
    true
}

fn change_text(c: IfChange) -> &'static str {
    [
        (IfChange::UP, "goes up"),
        (IfChange::DOWN, "goes down"),
        (IfChange::MTU, "changes MTU"),
        (IfChange::LINK, "changes link"),
        (IfChange::PREFERRED, "changes preferred address"),
        (IfChange::CREATE, "created"),
    ]
    .into_iter()
    .find(|(f, _)| c.intersects(*f))
    .map_or("sends unknown event", |(_, t)| t)
}
fn up_down(i: &Iface) -> &'static str {
    if i.is_up() {
        "up"
    } else {
        "down"
    }
}
fn show_addr(cli: &CliRef, a: &Ifa) {
    let kind = if a.flags.get().contains(IfFlags::IA_PRIMARY) {
        "Preferred, "
    } else if a.flags.get().contains(IfFlags::IA_SECONDARY) {
        "Secondary, "
    } else {
        ""
    };
    let opposite = if a.opposite.is_zero() { String::new() } else { format!("opposite {}, ", a.opposite) };
    cli_msg!(cli, -1003, "\t{}/{} ({kind}{opposite}scope {})", a.ip, a.prefix.pxlen(), a.scope.text());
}

/// One item of an interface pattern: `-"eth*" 10.0.0.0/8`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct IfacePattNode {
    pub positive: bool,
    /// Shell pattern, `None` for any name.
    pub pattern: Option<String>,
    /// Restriction to addresses, `None` or a prefix of zero length for any.
    pub prefix: Option<NetAddr>,
}

/// Interface pattern of one `interface ... { }` block.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct IfacePatt(pub Vec<IfacePattNode>);

impl IfacePatt {
    /// `iface_patt_match`
    pub fn matches(&self, i: &Iface, a: Option<&Ifa>) -> bool {
        for n in &self.0 {
            let mut pos = n.positive;
            if let Some(mut p) = n.pattern.as_deref() {
                // The minus sign may also be a part of the text.
                if let Some(rest) = p.strip_prefix('-') {
                    (p, pos) = (rest, !pos);
                }
                if !bird_lib::patmatch::patmatch(p, &i.name) {
                    continue;
                }
            }
            // In existing configurations `0.0.0.0/0` stands for all interfaces and
            // addresses, also for those of IPv6.
            let Some(prefix) = n.prefix.as_ref().filter(|p| p.pxlen() > 0) else { return pos };
            let Some(a) = a else { continue };
            // Peer addresses also match by their opposite end.
            if prefix.contains(a.ip)
                || a.flags.get().contains(IfFlags::IA_PEER) && prefix.contains(a.opposite)
            {
                return pos;
            }
        }
        false
    }
}

/// Item with an interface pattern, such as interface options of a protocol.
pub trait HasIfacePatt {
    fn patt(&self) -> &IfacePatt;
}
impl HasIfacePatt for IfacePatt {
    fn patt(&self) -> &IfacePatt {
        self
    }
}

/// First matching item (`iface_patt_find`).
pub fn iface_patt_find<'a, T: HasIfacePatt>(
    list: &'a [Rc<T>],
    i: &Iface,
    a: Option<&Ifa>,
) -> Option<&'a Rc<T>> {
    list.iter().find(|p| p.patt().matches(i, a))
}
