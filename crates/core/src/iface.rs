//! Interfaces and their addresses (`nest/iface.c`) and interface patterns.

use crate::attrs::Rta;
use crate::proto::ProtoId;
use crate::Core;
use bird_lib::{Ip4, IpAddr, MacAddr, NetAddr, Scope};
use std::cell::{Cell, RefCell};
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

/// Network interface. Compare by [`Rc::ptr_eq`]; objects stay valid as long as
/// somebody holds them, an interface which disappeared has `SHUTDOWN` set.
#[derive(Debug)]
pub struct Iface {
    pub name: String,
    pub flags: Cell<IfFlags>,
    pub mtu: Cell<u32>,
    /// OS index, zero when unknown (referenced by configuration only).
    pub index: Cell<u32>,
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
}

impl Iface {
    pub fn has(&self, f: IfFlags) -> bool {
        self.flags.get().contains(f)
    }
    pub fn is_up(&self) -> bool {
        self.has(IfFlags::UP)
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
    /// Patterns which select preferred addresses, from protocol `device`.
    pub(crate) preferred: Rc<Vec<IfacePatt>>,
}

#[allow(unused_variables)]
impl Core {
    pub fn if_find_by_index(&self, index: u32) -> Option<Rc<Iface>> {
        self.ifaces.list.iter().find(|i| i.index.get() == index && !i.has(IfFlags::SHUTDOWN)).cloned()
    }
    pub fn if_find_by_name(&self, name: &str) -> Option<Rc<Iface>> {
        self.ifaces.list.iter().find(|i| i.name == name && !i.has(IfFlags::SHUTDOWN)).cloned()
    }
    /// Find or create a placeholder with zero index (`if_get_by_name`).
    pub fn if_get_by_name(&mut self, name: &str) -> Rc<Iface> {
        todo!()
    }
    /// Create or update after a kernel notification. Protocols are notified
    /// through the deferred queue.
    pub fn if_update(&mut self, new: IfaceUpdate) -> Rc<Iface> {
        todo!()
    }
    pub fn if_delete(&mut self, i: &Rc<Iface>) {
        todo!()
    }
    pub fn ifa_update(&mut self, i: &Rc<Iface>, new: IfaUpdate) -> Rc<Ifa> {
        todo!()
    }
    pub fn ifa_delete(&mut self, i: &Rc<Iface>, prefix: &NetAddr, ip: IpAddr) {
        todo!()
    }
    /// Begin a scan: everything not touched until [`Core::if_end_update`] is
    /// removed there.
    pub fn if_start_update(&mut self) {
        todo!()
    }
    pub fn if_end_partial_update(&mut self, i: &Rc<Iface>) {
        todo!()
    }
    pub fn if_end_update(&mut self) {
        todo!()
    }
    /// Tell a starting protocol about all existing interfaces (`if_feed_baby`).
    pub fn if_feed(&mut self, pid: ProtoId) {
        todo!()
    }
    /// Use new patterns for selection of preferred addresses.
    pub fn if_set_preferred(&mut self, patts: Rc<Vec<IfacePatt>>) {
        todo!()
    }
    /// `if_choose_router_id`
    pub fn if_choose_router_id(&self, mask: Option<&IfacePatt>, old_id: u32) -> u32 {
        todo!()
    }
}

/// One item of an interface pattern: `-"eth*" 10.0.0.0/8`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct IfacePattNode {
    pub positive: bool,
    /// Shell pattern, `None` for any name.
    pub pattern: Option<String>,
    /// Restriction to addresses, `None` for any.
    pub prefix: Option<NetAddr>,
}

/// Interface pattern of one `interface ... { }` block.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct IfacePatt(pub Vec<IfacePattNode>);

impl IfacePatt {
    /// `iface_patt_match`
    pub fn matches(&self, i: &Iface, a: Option<&Ifa>) -> bool {
        for n in &self.0 {
            let pos = n.positive;
            if let Some(p) = &n.pattern {
                if !bird_lib::patmatch::patmatch(p, &i.name) {
                    continue;
                }
            }
            let Some(prefix) = &n.prefix else { return pos };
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
