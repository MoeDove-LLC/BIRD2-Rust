//! Object locks: exclusive access to ports and protocols on interfaces
//! (`nest/locks.c`).

use crate::arena::{Arena, Id};
use crate::evloop::{Hook, Owner};
use crate::iface::Iface;
use crate::Core;
use bird_lib::IpAddr;
use std::rc::Rc;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LockType {
    Udp,
    Tcp,
    Ip,
}

/// Identification of a locked object.
#[derive(Clone)]
pub struct LockSpec {
    pub ty: LockType,
    pub addr: IpAddr,
    /// `NONE` matches any.
    pub addr_local: IpAddr,
    pub port: u16,
    pub inst: u32,
    pub iface: Option<Rc<Iface>>,
    /// Used when the interface is unknown.
    pub vrf: Option<Rc<Iface>>,
}

pub struct ObjectLock {
    pub owner: Owner,
    pub spec: LockSpec,
    pub locked: bool,
    pub(crate) hook: Hook,
}
pub type LockId = Id<ObjectLock>;

#[derive(Default)]
pub struct Locks {
    pub(crate) arena: Arena<ObjectLock>,
    /// In order of requests.
    pub(crate) queue: Vec<LockId>,
}

#[allow(unused_variables)]
impl Core {
    /// Ask for a lock; the hook is called later, when it is acquired.
    pub fn olock_acquire(&mut self, owner: Owner, spec: LockSpec, hook: Hook) -> LockId {
        todo!()
    }
    pub fn olock_release(&mut self, id: LockId) {
        todo!()
    }
}
